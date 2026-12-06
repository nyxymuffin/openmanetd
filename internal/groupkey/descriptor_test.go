package groupkey_test

import (
	"testing"

	groupkeyv1 "github.com/openmanet/openmanetd/internal/api/openmanet/group_key/v1"
	"github.com/stretchr/testify/assert"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// keyHolder is the one message allowed to carry the CAK.
const keyHolder = "openmanet.group_key.v1.GroupKeyMaterial"

// TestDescriptors_onlyKeyMaterialCarriesCAK walks every message in both
// group_key/v1 files and fails if any message other than
// GroupKeyMaterial declares a cak field. A grep over generated code
// cannot check this: accessors match it too.
func TestDescriptors_onlyKeyMaterialCarriesCAK(t *testing.T) {
	files := []protoreflect.FileDescriptor{
		groupkeyv1.File_openmanet_group_key_v1_group_key_proto,
		groupkeyv1.File_openmanet_group_key_v1_group_key_service_proto,
	}

	var holders []string

	for _, fd := range files {
		walkMessages(fd.Messages(), func(md protoreflect.MessageDescriptor) {
			if md.Fields().ByName("cak") != nil {
				holders = append(holders, string(md.FullName()))
			}
		})
	}

	assert.Equal(t, []string{keyHolder}, holders)
}

// TestDescriptors_keyMaterialReachableOnlyFromPayload checks which
// messages embed GroupKeyMaterial: only GroupKeyPayload may, so the CAK
// travels only inside the payload (Export response, Apply request).
func TestDescriptors_keyMaterialReachableOnlyFromPayload(t *testing.T) {
	files := []protoreflect.FileDescriptor{
		groupkeyv1.File_openmanet_group_key_v1_group_key_proto,
		groupkeyv1.File_openmanet_group_key_v1_group_key_service_proto,
	}

	var embedders []string

	for _, fd := range files {
		walkMessages(fd.Messages(), func(md protoreflect.MessageDescriptor) {
			fields := md.Fields()
			for i := range fields.Len() {
				f := fields.Get(i)
				if f.Message() != nil && string(f.Message().FullName()) == keyHolder {
					embedders = append(embedders, string(md.FullName()))
				}
			}
		})
	}

	assert.Equal(t, []string{"openmanet.group_key.v1.GroupKeyPayload"}, embedders)
}

func walkMessages(msgs protoreflect.MessageDescriptors, fn func(protoreflect.MessageDescriptor)) {
	for i := range msgs.Len() {
		md := msgs.Get(i)
		fn(md)
		walkMessages(md.Messages(), fn)
	}
}
