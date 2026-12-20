package main

import "fmt"

// capsFlag is --caps: a bool flag that also takes a format, so `--caps`
// prints the text a person reads and `--caps=json` the JSON a preflight
// script reads (#210). A boolean flag, so `--caps` alone still needs no value.
type capsFlag string

const (
	capsOff  capsFlag = ""
	capsText capsFlag = "text"
	capsJSON capsFlag = "json"
)

func (c *capsFlag) String() string { return string(*c) }

func (c *capsFlag) Set(v string) error {
	switch v {
	case "true", "text":
		*c = capsText
	case "json":
		*c = capsJSON
	case "false":
		*c = capsOff
	default:
		return fmt.Errorf("want --caps or --caps=json, not %q", v)
	}
	return nil
}

func (c *capsFlag) IsBoolFlag() bool { return true }
