package secrets

import "fmt"

// Per-secret DEK ids and AAD conventions from docs/database.md:
// AAD = table|row|algorithm|version. Every encrypted column uses them so a
// ciphertext cannot be moved to another row or table.

// SettingID is the DEK id for an encrypted settings row.
func SettingID(key string) string { return "settings:" + key }

// SettingAAD binds a settings ciphertext to its key.
func SettingAAD(key string) []byte { return []byte("settings|" + key + "|0x0101|1") }

// SecretID is the DEK id for a secrets row.
func SecretID(id int64) string { return fmt.Sprintf("secret:%d", id) }

// SecretAAD binds a secrets ciphertext to its row.
func SecretAAD(id int64) []byte { return []byte(fmt.Sprintf("secrets|%d|0x0101|1", id)) }
