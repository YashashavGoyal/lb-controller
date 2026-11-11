// Package logger sets up structured JSON logging (logrus) for every binary.
package logger

import (
	"os"
	"strings"

	"github.com/sirupsen/logrus"
)

// Init configures the global logrus logger: JSON lines on stdout at the given level and
// returns it. level is "debug", "info", "warn" or "error"; anything else means info.
// Call sites use the package-level logrus functions (logrus.WithFields(...).Info(...)).
func Init(level string) *logrus.Logger {
	l := logrus.StandardLogger()
	l.SetOutput(os.Stdout)
	l.SetFormatter(&logrus.JSONFormatter{
		FieldMap: logrus.FieldMap{logrus.FieldKeyMsg: "msg", logrus.FieldKeyTime: "time"},
	})
	l.SetLevel(parseLevel(level))
	return l
}

func parseLevel(level string) logrus.Level {
	lvl, err := logrus.ParseLevel(strings.ToLower(strings.TrimSpace(level)))
	if err != nil {
		return logrus.InfoLevel
	}
	return lvl
}
