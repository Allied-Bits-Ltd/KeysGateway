// Command kmscheck drives a Kubernetes KMS v2 plugin through its gRPC socket, the way kube-apiserver does: Status,
// then Encrypt and Decrypt of a random 32-byte value (the size of the DEK seed kube-apiserver sends). It is an interop
// test tool for the gateway's Transit engine. It is built inside the plugin's Go module (see the Dockerfile), so it
// uses the plugin's own pinned gRPC and k8s.io/kms versions.
//
// It prints one line per step (name, ok/FAIL, a short detail) and never prints plaintexts or ciphertexts: only
// lengths, the key ID, and the key version read from the ciphertext's "vault:v<N>:" header.
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	pb "k8s.io/kms/apis/v2"
)

func main() {
	socket := flag.String("socket", "/opt/kms/vaultkms.socket", "path of the plugin's unix socket")
	expectKeyID := flag.String("expect-key-id", "", "key ID that Status and Encrypt must report (empty: any)")
	flag.Parse()

	failed := false
	step := func(name string, ok bool, detail string) {
		status := "ok"
		if !ok {
			status = "FAIL"
			failed = true
		}
		fmt.Printf("%-8s %-4s %s\n", name, status, detail)
	}

	// No transport security: the socket is a local unix socket, which is how kube-apiserver reaches a KMS plugin too.
	conn, err := grpc.NewClient("unix:"+*socket, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		step("connect", false, err.Error())
		os.Exit(1)
	}
	defer conn.Close()

	client := pb.NewKeyManagementServiceClient(conn)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	status, err := client.Status(ctx, &pb.StatusRequest{})
	if err != nil {
		step("status", false, err.Error())
		os.Exit(1)
	}
	step("status", status.GetHealthz() == "ok" && keyIDMatches(status.GetKeyId(), *expectKeyID),
		fmt.Sprintf("version=%s healthz=%s key_id=%q", status.GetVersion(), status.GetHealthz(), status.GetKeyId()))

	plaintext := make([]byte, 32)
	if _, err := rand.Read(plaintext); err != nil {
		step("encrypt", false, err.Error())
		os.Exit(1)
	}

	enc, err := client.Encrypt(ctx, &pb.EncryptRequest{Uid: "kmscheck", Plaintext: plaintext})
	if err != nil {
		step("encrypt", false, err.Error())
		os.Exit(1)
	}
	step("encrypt", len(enc.GetCiphertext()) > 0 && keyIDMatches(enc.GetKeyId(), *expectKeyID),
		fmt.Sprintf("key_id=%q ciphertext=%d bytes, key version %s", enc.GetKeyId(), len(enc.GetCiphertext()),
			ciphertextVersion(enc.GetCiphertext())))

	dec, err := client.Decrypt(ctx, &pb.DecryptRequest{Uid: "kmscheck", Ciphertext: enc.GetCiphertext(), KeyId: enc.GetKeyId()})
	if err != nil {
		step("decrypt", false, err.Error())
		os.Exit(1)
	}
	step("decrypt", bytes.Equal(dec.GetPlaintext(), plaintext),
		fmt.Sprintf("plaintext=%d bytes, equal=%t", len(dec.GetPlaintext()), bytes.Equal(dec.GetPlaintext(), plaintext)))

	if failed {
		os.Exit(1)
	}
}

func keyIDMatches(got, want string) bool {
	return want == "" || got == want
}

// ciphertextVersion returns N from a "vault:v<N>:" header, or "?" when there is none.
func ciphertextVersion(ciphertext []byte) string {
	s := string(ciphertext)
	if !strings.HasPrefix(s, "vault:v") {
		return "?"
	}
	rest := s[len("vault:v"):]
	if i := strings.IndexByte(rest, ':'); i > 0 {
		return rest[:i]
	}
	return "?"
}
