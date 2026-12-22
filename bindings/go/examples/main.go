// Run: go run . <example> [a directory for keys-and-files to leave its files in]
// where <example> is one of: secretbox, box, box384, box512, secretstream-file, keys-and-files, sign, sign257, sign431,
// password-hashing, misc
package main

import (
	"fmt"
	"os"
)

func main() {
	if len(os.Args) != 2 && (len(os.Args) != 3 || os.Args[1] != "keys-and-files") {
		fmt.Fprintln(os.Stderr, "usage: go run . <secretbox|box|box384|box512|secretstream-file|keys-and-files|sign|sign257|sign431|password-hashing|misc> [directory]")
		os.Exit(1)
	}

	dir := ""
	if len(os.Args) == 3 {
		dir = os.Args[2]
	}
	var err error
	switch os.Args[1] {
	case "secretbox":
		err = runSecretbox()
	case "box":
		err = runBox()
	case "box384":
		err = runBox384()
	case "box512":
		err = runBox512()
	case "secretstream-file":
		err = runSecretstreamFile()
	case "keys-and-files":
		err = runKeysAndFiles(dir)
	case "sign":
		err = runSign()
	case "sign257":
		err = runSign257()
	case "sign431":
		err = runSign431()
	case "password-hashing":
		err = runPasswordHashing()
	case "misc":
		err = runMisc()
	default:
		fmt.Fprintf(os.Stderr, "unknown example %q\n", os.Args[1])
		os.Exit(1)
	}

	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}
