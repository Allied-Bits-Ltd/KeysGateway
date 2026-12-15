# Argo CD Vault Plugin (argocd-vault-plugin) built from its tagged source, for the interop run. Test tool only.
# The plugin is a Go program that Argo CD runs as a config management plugin; the run uses its command line, which is
# what Argo CD calls.
ARG AVP_VERSION=v1.18.1
FROM golang:1.24
ARG AVP_VERSION
RUN go install github.com/argoproj-labs/argocd-vault-plugin@${AVP_VERSION} \
 && cp /go/bin/argocd-vault-plugin /usr/local/bin/ && argocd-vault-plugin version
