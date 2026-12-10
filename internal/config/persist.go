package config

import (
	"cmp"
	"errors"
	"fmt"
	"os"
	"slices"
	"strconv"
	"time"

	"gopkg.in/yaml.v3"
)

// GetConfigFilePath returns the path of the config file currently in use.
func (c *Config) GetConfigFilePath() string {
	return c.v.ConfigFileUsed()
}

// PersistBLOSConfig updates the blos.enable value in the YAML config file
// and refreshes the in-memory config state. It preserves comments and key
// ordering in the YAML file by operating on the yaml.Node tree.
func (c *Config) PersistBLOSConfig(enable bool) error {
	c.persistMu.Lock()
	defer c.persistMu.Unlock()

	filePath := c.v.ConfigFileUsed()
	if filePath == "" {
		return fmt.Errorf("no config file path configured")
	}

	data, err := os.ReadFile(filePath)
	if err != nil {
		return fmt.Errorf("reading config file: %w", err)
	}

	var doc yaml.Node

	err = yaml.Unmarshal(data, &doc)
	if err != nil {
		return fmt.Errorf("parsing config file: %w", err)
	}

	err = setBLOSEnable(&doc, enable)
	if err != nil {
		return fmt.Errorf("updating blos.enable: %w", err)
	}

	out, err := yaml.Marshal(&doc)
	if err != nil {
		return fmt.Errorf("marshaling config: %w", err)
	}

	//nolint:gosec // config file permissions match the original file
	err = os.WriteFile(filePath, out, 0644)
	if err != nil {
		return fmt.Errorf("writing config file: %w", err)
	}

	// Update in-memory state immediately without waiting for fsnotify.
	c.v.Set("blos.enable", enable)
	c.reload()

	return nil
}

// setBLOSEnable finds or creates the blos.enable key in the YAML document
// node tree and sets its value.
func setBLOSEnable(doc *yaml.Node, enable bool) error {
	if doc.Kind != yaml.DocumentNode || len(doc.Content) == 0 {
		return fmt.Errorf("unexpected YAML structure: expected document node")
	}

	root := doc.Content[0]
	if root.Kind != yaml.MappingNode {
		return fmt.Errorf("unexpected YAML structure: expected mapping node at root")
	}

	// Find or create the "blos" mapping
	blosMapping := findOrCreateMapping(root, "blos")

	// Find or create the "enable" key within the blos mapping
	setScalarValue(blosMapping, "enable", fmt.Sprintf("%t", enable))

	return nil
}

// findOrCreateMapping finds a key in a mapping node and returns its value node.
// If the key doesn't exist, it creates a new mapping entry. The value node
// is expected to be (or created as) a mapping node.
func findOrCreateMapping(mapping *yaml.Node, key string) *yaml.Node {
	for i := 0; i < len(mapping.Content)-1; i += 2 {
		if mapping.Content[i].Value == key {
			return mapping.Content[i+1]
		}
	}

	// Key not found; create it
	keyNode := &yaml.Node{
		Kind:  yaml.ScalarNode,
		Tag:   "!!str",
		Value: key,
	}
	valueNode := &yaml.Node{
		Kind: yaml.MappingNode,
		Tag:  "!!map",
	}
	mapping.Content = append(mapping.Content, keyNode, valueNode)

	return valueNode
}

// setScalarValue finds a key in a mapping node and sets its scalar value.
// If the key doesn't exist, it creates a new entry.
func setScalarValue(mapping *yaml.Node, key string, value string) {
	setScalarWithTag(mapping, key, value, "!!bool")
}

// setScalarWithTag finds a key in a mapping node and sets its scalar value
// with the given YAML tag. If the key doesn't exist, it creates a new entry.
func setScalarWithTag(mapping *yaml.Node, key string, value string, tag string) {
	for i := 0; i < len(mapping.Content)-1; i += 2 {
		if mapping.Content[i].Value == key {
			mapping.Content[i+1].Value = value
			mapping.Content[i+1].Tag = tag

			return
		}
	}

	// Key not found; create it
	keyNode := &yaml.Node{
		Kind:  yaml.ScalarNode,
		Tag:   "!!str",
		Value: key,
	}
	valueNode := &yaml.Node{
		Kind:  yaml.ScalarNode,
		Tag:   tag,
		Value: value,
	}
	mapping.Content = append(mapping.Content, keyNode, valueNode)
}

// PersistCommsConfig updates the comms.enable and comms.controlSource values
// in the YAML config file and refreshes the in-memory config state. It
// preserves comments and key ordering by operating on the yaml.Node tree.
func (c *Config) PersistCommsConfig(enable bool, controlSource string) error {
	c.persistMu.Lock()
	defer c.persistMu.Unlock()

	filePath := c.v.ConfigFileUsed()
	if filePath == "" {
		return fmt.Errorf("no config file path configured")
	}

	data, err := os.ReadFile(filePath)
	if err != nil {
		return fmt.Errorf("reading config file: %w", err)
	}

	var doc yaml.Node

	err = yaml.Unmarshal(data, &doc)
	if err != nil {
		return fmt.Errorf("parsing config file: %w", err)
	}

	if err = setCommsConfig(&doc, enable, controlSource); err != nil {
		return fmt.Errorf("updating comms config: %w", err)
	}

	out, err := yaml.Marshal(&doc)
	if err != nil {
		return fmt.Errorf("marshaling config: %w", err)
	}

	//nolint:gosec // config file permissions match the original file
	err = os.WriteFile(filePath, out, 0644)
	if err != nil {
		return fmt.Errorf("writing config file: %w", err)
	}

	// Update in-memory state immediately without waiting for fsnotify.
	c.v.Set("comms.enable", enable)
	c.v.Set("comms.controlSource", controlSource)
	c.reload()

	return nil
}

// setCommsConfig finds or creates the comms section in the YAML document and
// sets the enable and controlSource keys.
func setCommsConfig(doc *yaml.Node, enable bool, controlSource string) error {
	if doc.Kind != yaml.DocumentNode || len(doc.Content) == 0 {
		return fmt.Errorf("unexpected YAML structure: expected document node")
	}

	root := doc.Content[0]
	if root.Kind != yaml.MappingNode {
		return fmt.Errorf("unexpected YAML structure: expected mapping node at root")
	}

	commsMapping := findOrCreateMapping(root, "comms")
	setScalarValue(commsMapping, "enable", fmt.Sprintf("%t", enable))
	setScalarWithTag(commsMapping, "controlSource", controlSource, "!!str")

	return nil
}

// PersistCommsAudio updates the provided comms.audio.* values in the YAML
// config file and refreshes the in-memory config state. Nil fields are
// not written. It preserves comments and key ordering by operating on the
// yaml.Node tree.
func (c *Config) PersistCommsAudio(speakerVolume, micVolume *int, agc *bool) error {
	c.persistMu.Lock()
	defer c.persistMu.Unlock()

	filePath := c.v.ConfigFileUsed()
	if filePath == "" {
		return fmt.Errorf("no config file path configured")
	}

	data, err := os.ReadFile(filePath)
	if err != nil {
		return fmt.Errorf("reading config file: %w", err)
	}

	var doc yaml.Node

	err = yaml.Unmarshal(data, &doc)
	if err != nil {
		return fmt.Errorf("parsing config file: %w", err)
	}

	if err = setCommsAudio(&doc, speakerVolume, micVolume, agc); err != nil {
		return fmt.Errorf("updating comms.audio config: %w", err)
	}

	out, err := yaml.Marshal(&doc)
	if err != nil {
		return fmt.Errorf("marshaling config: %w", err)
	}

	//nolint:gosec // config file permissions match the original file
	err = os.WriteFile(filePath, out, 0644)
	if err != nil {
		return fmt.Errorf("writing config file: %w", err)
	}

	// Update in-memory state immediately without waiting for fsnotify.
	if speakerVolume != nil {
		c.v.Set("comms.audio.speakerVolume", *speakerVolume)
	}

	if micVolume != nil {
		c.v.Set("comms.audio.micVolume", *micVolume)
	}

	if agc != nil {
		c.v.Set("comms.audio.agc", *agc)
	}

	c.reload()

	return nil
}

// setCommsAudio finds or creates the comms.audio mapping in the YAML
// document node tree and sets the provided values.
func setCommsAudio(doc *yaml.Node, speakerVolume, micVolume *int, agc *bool) error {
	if doc.Kind != yaml.DocumentNode || len(doc.Content) == 0 {
		return fmt.Errorf("unexpected YAML structure: expected document node")
	}

	root := doc.Content[0]
	if root.Kind != yaml.MappingNode {
		return fmt.Errorf("unexpected YAML structure: expected mapping node at root")
	}

	commsMapping := findOrCreateMapping(root, "comms")
	audioMapping := findOrCreateMapping(commsMapping, "audio")

	if speakerVolume != nil {
		setScalarWithTag(audioMapping, "speakerVolume", strconv.Itoa(*speakerVolume), "!!int")
	}

	if micVolume != nil {
		setScalarWithTag(audioMapping, "micVolume", strconv.Itoa(*micVolume), "!!int")
	}

	if agc != nil {
		setScalarWithTag(audioMapping, "agc", fmt.Sprintf("%t", *agc), "!!bool")
	}

	return nil
}

// PersistCommsLinkAlerts updates the provided comms.linkAlerts.* values in
// the YAML config file and refreshes the in-memory config state. Nil fields
// are not written. restoredAfter is stored as whole seconds. It preserves
// comments and key ordering by operating on the yaml.Node tree.
func (c *Config) PersistCommsLinkAlerts(noPeersBlock, restoredTone *bool, restoredAfter *time.Duration) error {
	c.persistMu.Lock()
	defer c.persistMu.Unlock()

	// Normalize once so the file always equals the effective value: round to
	// whole seconds, then clamp to the supported range.
	if restoredAfter != nil {
		norm := clampDuration(restoredAfter.Round(time.Second),
			CommsLinkAlertsRestoredAfterMin, CommsLinkAlertsRestoredAfterMax)
		restoredAfter = &norm
	}

	filePath := c.v.ConfigFileUsed()
	if filePath == "" {
		return errors.New("no config file path configured")
	}

	data, err := os.ReadFile(filePath)
	if err != nil {
		return fmt.Errorf("reading config file: %w", err)
	}

	var doc yaml.Node

	err = yaml.Unmarshal(data, &doc)
	if err != nil {
		return fmt.Errorf("parsing config file: %w", err)
	}

	if err = setCommsLinkAlerts(&doc, noPeersBlock, restoredTone, restoredAfter); err != nil {
		return fmt.Errorf("updating comms.linkAlerts config: %w", err)
	}

	out, err := yaml.Marshal(&doc)
	if err != nil {
		return fmt.Errorf("marshaling config: %w", err)
	}

	//nolint:gosec // config file permissions match the original file
	err = os.WriteFile(filePath, out, 0644)
	if err != nil {
		return fmt.Errorf("writing config file: %w", err)
	}

	// Update in-memory state immediately without waiting for fsnotify.
	if noPeersBlock != nil {
		c.v.Set("comms.linkAlerts.noPeersBlock", *noPeersBlock)
	}

	if restoredTone != nil {
		c.v.Set("comms.linkAlerts.restoredTone", *restoredTone)
	}

	if restoredAfter != nil {
		c.v.Set("comms.linkAlerts.restoredAfterSeconds", int(restoredAfter.Seconds()))
	}

	c.reload()

	return nil
}

// setCommsLinkAlerts finds or creates the comms.linkAlerts mapping in the
// YAML document node tree and sets the provided values.
func setCommsLinkAlerts(doc *yaml.Node, noPeersBlock, restoredTone *bool, restoredAfter *time.Duration) error {
	if doc.Kind != yaml.DocumentNode || len(doc.Content) == 0 {
		return errors.New("unexpected YAML structure: expected document node")
	}

	root := doc.Content[0]
	if root.Kind != yaml.MappingNode {
		return errors.New("unexpected YAML structure: expected mapping node at root")
	}

	commsMapping := findOrCreateMapping(root, "comms")
	alertsMapping := findOrCreateMapping(commsMapping, "linkAlerts")

	if noPeersBlock != nil {
		setScalarWithTag(alertsMapping, "noPeersBlock", fmt.Sprintf("%t", *noPeersBlock), "!!bool")
	}

	if restoredTone != nil {
		setScalarWithTag(alertsMapping, "restoredTone", fmt.Sprintf("%t", *restoredTone), "!!bool")
	}

	if restoredAfter != nil {
		setScalarWithTag(alertsMapping, "restoredAfterSeconds", strconv.Itoa(int(restoredAfter.Seconds())), "!!int")
	}

	return nil
}

// PersistGNSSConfig updates the GNSS configuration in the YAML config file
// and refreshes the in-memory config state. It preserves comments and key
// ordering in the YAML file by operating on the yaml.Node tree.
func (c *Config) PersistGNSSConfig(enable, sendAsNMEA, sendAsCoT bool, cotUID, source string) error {
	c.persistMu.Lock()
	defer c.persistMu.Unlock()

	filePath := c.v.ConfigFileUsed()
	if filePath == "" {
		return fmt.Errorf("no config file path configured")
	}

	data, err := os.ReadFile(filePath)
	if err != nil {
		return fmt.Errorf("reading config file: %w", err)
	}

	var doc yaml.Node

	err = yaml.Unmarshal(data, &doc)
	if err != nil {
		return fmt.Errorf("parsing config file: %w", err)
	}

	if err = setGNSSConfig(&doc, enable, sendAsNMEA, sendAsCoT, cotUID, source); err != nil {
		return fmt.Errorf("updating gnss config: %w", err)
	}

	out, err := yaml.Marshal(&doc)
	if err != nil {
		return fmt.Errorf("marshaling config: %w", err)
	}

	//nolint:gosec // config file permissions match the original file
	err = os.WriteFile(filePath, out, 0644)
	if err != nil {
		return fmt.Errorf("writing config file: %w", err)
	}

	// Update in-memory state immediately without waiting for fsnotify.
	c.v.Set("gnss.enable", enable)
	c.v.Set("gnss.sendAsExternalGNSSSource.sendAsNMEA", sendAsNMEA)
	c.v.Set("gnss.sendAsExternalGNSSSource.sendAsCoT", sendAsCoT)
	c.v.Set("gnss.sendAsExternalGNSSSource.cotUID", cotUID)
	c.v.Set("gnss.source", source)
	c.reload()

	return nil
}

// PersistSetupAndAuth atomically flips setup.complete and auth.enable in a
// single yaml read-modify-write. The setup wizard handler calls this exactly
// once at the end of a successful ApplySetup so the device transitions from
// "wizard reachable, auth off" to "wizard locked, auth on" in one durable
// step. Splitting the writes opens a window where a crash between them leaves
// auth on without the user ever finishing setup, locking them out — which is
// why this is a single combined helper rather than two independent setters.
func (c *Config) PersistSetupAndAuth(setupComplete, authEnable bool) error {
	c.persistMu.Lock()
	defer c.persistMu.Unlock()

	filePath := c.v.ConfigFileUsed()
	if filePath == "" {
		return fmt.Errorf("no config file path configured")
	}

	data, err := os.ReadFile(filePath)
	if err != nil {
		return fmt.Errorf("reading config file: %w", err)
	}

	var doc yaml.Node

	err = yaml.Unmarshal(data, &doc)
	if err != nil {
		return fmt.Errorf("parsing config file: %w", err)
	}

	if err = setSetupAndAuth(&doc, setupComplete, authEnable); err != nil {
		return fmt.Errorf("updating setup/auth config: %w", err)
	}

	out, err := yaml.Marshal(&doc)
	if err != nil {
		return fmt.Errorf("marshaling config: %w", err)
	}

	//nolint:gosec // config file permissions match the original file
	err = os.WriteFile(filePath, out, 0644)
	if err != nil {
		return fmt.Errorf("writing config file: %w", err)
	}

	c.v.Set("setup.complete", setupComplete)
	c.v.Set("auth.enable", authEnable)
	c.reload()

	return nil
}

// setSetupAndAuth finds or creates the setup and auth sections in the YAML
// document and sets setup.complete and auth.enable in a single pass.
func setSetupAndAuth(doc *yaml.Node, setupComplete, authEnable bool) error {
	if doc.Kind != yaml.DocumentNode || len(doc.Content) == 0 {
		return fmt.Errorf("unexpected YAML structure: expected document node")
	}

	root := doc.Content[0]
	if root.Kind != yaml.MappingNode {
		return fmt.Errorf("unexpected YAML structure: expected mapping node at root")
	}

	setupMapping := findOrCreateMapping(root, "setup")
	setScalarValue(setupMapping, "complete", strconv.FormatBool(setupComplete))

	authMapping := findOrCreateMapping(root, "auth")
	setScalarValue(authMapping, "enable", strconv.FormatBool(authEnable))

	return nil
}

// setGNSSConfig finds or creates the gnss section in the YAML document and
// sets all GNSS configuration keys.
func setGNSSConfig(doc *yaml.Node, enable, sendAsNMEA, sendAsCoT bool, cotUID, source string) error {
	if doc.Kind != yaml.DocumentNode || len(doc.Content) == 0 {
		return fmt.Errorf("unexpected YAML structure: expected document node")
	}

	root := doc.Content[0]
	if root.Kind != yaml.MappingNode {
		return fmt.Errorf("unexpected YAML structure: expected mapping node at root")
	}

	gnssMapping := findOrCreateMapping(root, "gnss")
	setScalarValue(gnssMapping, "enable", strconv.FormatBool(enable))
	setScalarWithTag(gnssMapping, "source", source, "!!str")

	sendMapping := findOrCreateMapping(gnssMapping, "sendAsExternalGNSSSource")
	setScalarValue(sendMapping, "sendAsNMEA", strconv.FormatBool(sendAsNMEA))
	setScalarValue(sendMapping, "sendAsCoT", strconv.FormatBool(sendAsCoT))
	setScalarWithTag(sendMapping, "cotUID", cotUID, "!!str")

	return nil
}

// PersistCommsP25 updates comms.radioId and the comms.fne settings (all but
// secretFile) in the YAML config file and refreshes the in-memory state.
// A nil argument leaves that part unchanged.
func (c *Config) PersistCommsP25(radioID *int, fne *CommsFNE) error {
	return c.persistYAML(func(root *yaml.Node) {
		comms := findOrCreateMapping(root, "comms")

		if radioID != nil {
			setScalarWithTag(comms, "radioId", strconv.Itoa(*radioID), "!!int")
		}

		if fne == nil {
			return
		}

		m := findOrCreateMapping(comms, "fne")
		setScalarWithTag(m, "enable", strconv.FormatBool(fne.Enable), "!!bool")
		setScalarWithTag(m, "address", fne.Address, "!!str")
		setScalarWithTag(m, "peerId", strconv.Itoa(fne.PeerID), "!!int")
		setScalarWithTag(m, "identity", fne.Identity, "!!str")

		setTalkGroupMap(m, "talkGroups", fne.TalkGroups, "!!int", func(v any) string { return fmt.Sprint(v) })
	}, func() {
		if radioID != nil {
			c.v.Set("comms.radioId", *radioID)
		}

		if fne != nil {
			c.v.Set("comms.fne.enable", fne.Enable)
			c.v.Set("comms.fne.address", fne.Address)
			c.v.Set("comms.fne.peerId", fne.PeerID)
			c.v.Set("comms.fne.identity", fne.Identity)
			c.v.Set("comms.fne.talkGroups", fne.TalkGroups)
		}
	})
}

// PersistCommsKeyFile sets comms.encryption.keyFile.
func (c *Config) PersistCommsKeyFile(path string) error {
	return c.persistYAML(func(root *yaml.Node) {
		enc := findOrCreateMapping(findOrCreateMapping(root, "comms"), "encryption")
		setScalarWithTag(enc, "keyFile", path, "!!str")
	}, func() {
		c.v.Set("comms.encryption.keyFile", path)
	})
}

// persistYAML edits the config file's node tree with edit (preserving
// comments and ordering), writes it, then applies the same change in memory
// with set and reloads.
func (c *Config) persistYAML(edit func(root *yaml.Node), set func()) error {
	c.persistMu.Lock()
	defer c.persistMu.Unlock()

	filePath := c.v.ConfigFileUsed()
	if filePath == "" {
		return errors.New("no config file path configured")
	}

	data, err := os.ReadFile(filePath)
	if err != nil {
		return fmt.Errorf("reading config file: %w", err)
	}

	var doc yaml.Node
	if err = yaml.Unmarshal(data, &doc); err != nil {
		return fmt.Errorf("parsing config file: %w", err)
	}

	if doc.Kind != yaml.DocumentNode || len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode {
		return errors.New("unexpected YAML structure: expected a mapping document")
	}

	edit(doc.Content[0])

	out, err := yaml.Marshal(&doc)
	if err != nil {
		return fmt.Errorf("marshaling config: %w", err)
	}

	//nolint:gosec // config file permissions match the original file
	if err = os.WriteFile(filePath, out, 0644); err != nil {
		return fmt.Errorf("writing config file: %w", err)
	}

	set()
	c.reload()

	return nil
}

// PersistCommsEncryptedTalkGroups replaces comms.encryption.talkGroups
// (talk group number to key ID); key IDs are written in hex.
func (c *Config) PersistCommsEncryptedTalkGroups(groups map[string]any) error {
	return c.persistYAML(func(root *yaml.Node) {
		enc := findOrCreateMapping(findOrCreateMapping(root, "comms"), "encryption")
		setTalkGroupMap(enc, "talkGroups", groups, "!!int", func(v any) string { return fmt.Sprintf("0x%04X", v) })
	}, func() {
		c.v.Set("comms.encryption.talkGroups", groups)
	})
}

// PersistCommsTalkGroupName sets comms.talkGroupNames[tg]; an empty name
// removes it.
func (c *Config) PersistCommsTalkGroupName(tg int, name string) error {
	names := c.GetCommsTalkGroupNames()
	if name == "" {
		delete(names, tg)
	} else {
		names[tg] = name
	}

	raw := make(map[string]any, len(names))
	for k, v := range names {
		raw[strconv.Itoa(k)] = v
	}

	return c.persistYAML(func(root *yaml.Node) {
		setTalkGroupMap(findOrCreateMapping(root, "comms"), "talkGroupNames", raw, "!!str", func(v any) string { return fmt.Sprint(v) })
	}, func() {
		c.v.Set("comms.talkGroupNames", raw)
	})
}

// setTalkGroupMap replaces parent[key] with a mapping of talk group numbers
// (in numeric order) to values formatted by format and tagged tag.
func setTalkGroupMap(parent *yaml.Node, key string, m map[string]any, tag string, format func(any) string) {
	node := findOrCreateMapping(parent, key)
	node.Kind, node.Tag, node.Value, node.Style, node.Content = yaml.MappingNode, "!!map", "", 0, nil

	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}

	slices.SortFunc(keys, func(a, b string) int { // numeric order: "2" before "10"
		return cmp.Or(cmp.Compare(len(a), len(b)), cmp.Compare(a, b))
	})

	for _, k := range keys {
		node.Content = append(node.Content,
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!int", Value: k},
			&yaml.Node{Kind: yaml.ScalarNode, Tag: tag, Value: format(m[k])})
	}
}
