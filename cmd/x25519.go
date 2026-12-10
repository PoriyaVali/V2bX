package cmd

import (
	"bufio"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/PoriyaVali/V2bX/common/crypt"

	"github.com/spf13/cobra"
	"golang.org/x/crypto/curve25519"
)

var x25519Command = cobra.Command{
	Use:   "x25519",
	Short: "Generate key pair for x25519 key exchange",
	Run: func(cmd *cobra.Command, args []string) {
		executeX25519()
	},
}

func init() {
	command.AddCommand(&x25519Command)
}

func executeX25519() {
	executeX25519WithIO(os.Stdin, os.Stdout)
}

func executeX25519WithIO(in io.Reader, out io.Writer) {
	var output string
	var err error
	defer func() {
		fmt.Fprintln(out, output)
	}()
	reader := bufio.NewReader(in)
	readLine := func() (string, bool) {
		line, rerr := reader.ReadString('\n')
		if rerr != nil && len(line) == 0 {
			return "", false
		}
		return strings.TrimSpace(line), true
	}
	var privateKey []byte
	var publicKey []byte
	var key string
	fmt.Fprintln(out, "Generate key based on node info? | تولید کلید بر اساس اطلاعات نود؟ (Y/n)")
	yes, ok := readLine()
	ans := strings.ToLower(yes)
	if ok && (ans == "" || ans == "y" || ans == "yes") {
		fmt.Fprintln(out, "Enter node ID: | شناسه نود را وارد کنید:")
		temp, _ := readLine()
		key = temp
		fmt.Fprintln(out, "Enter node type: | نوع نود را وارد کنید:")
		temp, _ = readLine()
		key += strings.ToLower(temp)
		fmt.Fprintln(out, "Enter Token: | توکن را وارد کنید:")
		temp, _ = readLine()
		key += temp
		privateKey = crypt.GenX25519Private([]byte(key))
	} else {
		privateKey = make([]byte, curve25519.ScalarSize)
		if _, err = rand.Read(privateKey); err != nil {
			output = Err("read rand error: ", err)
			return
		}
	}
	if publicKey, err = curve25519.X25519(privateKey, curve25519.Basepoint); err != nil {
		output = Err("gen X25519 error: ", err)
		return
	}
	p := base64.RawURLEncoding.EncodeToString(privateKey)
	output = fmt.Sprint("Private key: ",
		p,
		"\nPublic key: ",
		base64.RawURLEncoding.EncodeToString(publicKey))
}
