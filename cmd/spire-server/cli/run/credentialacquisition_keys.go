package run

import (
	"fmt"
	"reflect"
	"strings"

	credentialacquisition "github.com/TWI-Unified-Model/tacra/casserver"
	"github.com/hashicorp/hcl"
	"github.com/hashicorp/hcl/hcl/token"
)

// unusedKeyPositionsField is the name of the field that recordingUnusedKeys
// adds to a struct.
const unusedKeyPositionsField = "UnusedKeyPositions"

// unusedCredentialAcquisitionKeys returns the keys inside the experimental
// credential_acquisition block of the configuration that the CAS Server
// Plug-in of TACRA does not declare. A key is named by the path that leads to
// it inside the block, for example target[<name>].acceptable_cks.
//
// HCL drops such a key without a message, and the configuration of the
// Plug-in does not record the keys that HCL did not use, as the configuration
// of SPIRE does. So the configuration is decoded a second time, into a type
// that has the shape of the configuration of the Plug-in and in which every
// struct records them.
func unusedCredentialAcquisitionKeys(data string) (map[string][]token.Pos, error) {
	block := recordingUnusedKeys(reflect.TypeFor[*credentialacquisition.Config]())
	experimental := reflect.StructOf([]reflect.StructField{{Name: "CredentialAcquisition", Type: block, Tag: `hcl:"credential_acquisition"`}})
	server := reflect.StructOf([]reflect.StructField{{Name: "Experimental", Type: experimental, Tag: `hcl:"experimental"`}})
	file := reflect.New(reflect.StructOf([]reflect.StructField{{Name: "Server", Type: server, Tag: `hcl:"server"`}}))
	if err := hcl.Decode(file.Interface(), data); err != nil {
		return nil, err
	}

	unused := make(map[string][]token.Pos)
	collectUnusedKeys(file.Elem().Field(0).Field(0).Field(0), "", unused)
	return unused, nil
}

// recordingUnusedKeys returns a type of the same shape as t in which every
// struct with an exported field also has the field unusedKeyPositionsField,
// where HCL records the keys that it did not use. A struct that embeds another
// struct is left as it is: HCL flattens an embedded struct into the struct
// that holds it, or skips it, and the type built here would not decode the
// same way.
func recordingUnusedKeys(t reflect.Type) reflect.Type {
	switch t.Kind() {
	case reflect.Pointer:
		return reflect.PointerTo(recordingUnusedKeys(t.Elem()))
	case reflect.Slice:
		return reflect.SliceOf(recordingUnusedKeys(t.Elem()))
	case reflect.Map:
		return reflect.MapOf(t.Key(), recordingUnusedKeys(t.Elem()))
	case reflect.Struct:
		var fields []reflect.StructField
		for field := range t.Fields() {
			if field.Anonymous {
				return t
			}
			if !field.IsExported() || field.Name == unusedKeyPositionsField {
				continue
			}
			fields = append(fields, reflect.StructField{Name: field.Name, Type: recordingUnusedKeys(field.Type), Tag: field.Tag})
		}
		if len(fields) == 0 {
			return t
		}
		fields = append(fields, reflect.StructField{
			Name: unusedKeyPositionsField,
			Type: reflect.TypeFor[map[string][]token.Pos](),
			Tag:  `hcl:",unusedKeyPositions"`,
		})
		return reflect.StructOf(fields)
	default:
		return t
	}
}

// collectUnusedKeys adds to unused the keys that the structs of v recorded,
// each under the path that leads to it: the name of a block, and in brackets
// the label of a labeled block.
func collectUnusedKeys(v reflect.Value, path string, unused map[string][]token.Pos) {
	switch v.Kind() {
	case reflect.Pointer:
		if !v.IsNil() {
			collectUnusedKeys(v.Elem(), path, unused)
		}
	case reflect.Slice:
		for i := range v.Len() {
			collectUnusedKeys(v.Index(i), path, unused)
		}
	case reflect.Map:
		for label, entry := range v.Seq2() {
			collectUnusedKeys(entry, fmt.Sprintf("%s[%v]", path, label), unused)
		}
	case reflect.Struct:
		recorded := v.FieldByName(unusedKeyPositionsField)
		if !recorded.IsValid() || !recorded.CanInterface() {
			return
		}
		keyPositions, ok := reflect.TypeAssert[map[string][]token.Pos](recorded)
		if !ok {
			return
		}
		prefix := path
		if prefix != "" {
			prefix += "."
		}
		for key, positions := range keyPositions {
			unused[prefix+key] = positions
		}
		for field, value := range v.Fields() {
			if field.Name == unusedKeyPositionsField {
				continue
			}
			name, _, _ := strings.Cut(field.Tag.Get("hcl"), ",")
			if name == "" {
				name = field.Name
			}
			collectUnusedKeys(value, prefix+name, unused)
		}
	}
}
