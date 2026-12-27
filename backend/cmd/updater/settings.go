package main

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/spf13/viper"
)

// settings are the only values of manager.yaml an update needs. They are
// read from the files of the administrator, never from the Manager.
type settings struct {
	databasePath string
	httpAddress  string
	tlsCertFile  string
}

// loadSettings reads manager.yaml like the Manager does: the MONOOPS_*
// variables of manager.env, given by the unit, win over the file.
func loadSettings(directory string) (settings, error) {
	v := viper.New()
	v.SetConfigFile(filepath.Join(directory, "manager.yaml"))
	v.SetEnvPrefix("MONOOPS")
	v.SetEnvKeyReplacer(strings.NewReplacer(".", "_", "-", "_"))
	v.AutomaticEnv()
	v.SetDefault("http_address", ":8080")
	v.SetDefault("database_path", "")
	v.SetDefault("tls_cert_file", "")
	if err := v.ReadInConfig(); err != nil {
		return settings{}, fmt.Errorf("read the configuration of the Manager: %w", err)
	}
	loaded := settings{
		databasePath: v.GetString("database_path"), httpAddress: v.GetString("http_address"), tlsCertFile: v.GetString("tls_cert_file"),
	}
	if !filepath.IsAbs(loaded.databasePath) {
		return settings{}, errors.New("database_path must be an absolute path in manager.yaml")
	}
	return loaded, nil
}
