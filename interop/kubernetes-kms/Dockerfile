# Builds the vault-kubernetes-kms plugin at a pinned release, together with the kmscheck gRPC test client, into one
# image. Test tool only: nothing here is a gateway dependency. Build context: this directory.
#   docker build -t kg-vault-kubernetes-kms:v1.4.0 interop/kubernetes-kms
FROM golang:1.25@sha256:699337d620559a59b4a2bb298ad59611e535d2ee755a34cf2d2a98f37578dc80 AS build
ARG VKK_TAG=v1.4.0
ARG VKK_COMMIT=a4ce7ca04aa211fefa6610dd2d695b89f9c65a32
RUN git clone --quiet --depth 1 --branch "$VKK_TAG" https://github.com/FalcoSuessgott/vault-kubernetes-kms /src \
 && test "$(git -C /src rev-parse HEAD)" = "$VKK_COMMIT"
WORKDIR /src
RUN go mod download && go mod verify
COPY kmscheck/main.go cmd/kg_kmscheck/main.go
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-X main.version=${VKK_TAG#v}" -o /out/vault-kubernetes-kms main.go \
 && CGO_ENABLED=0 go build -trimpath -o /out/kmscheck ./cmd/kg_kmscheck

# The plugin's own runtime base, at the digest its Dockerfile pins.
FROM gcr.io/distroless/static-debian12@sha256:6447365a6337c3732f412d1b74357b30a633831955b2bc45552b0086be907687
COPY --from=build /out/vault-kubernetes-kms /out/kmscheck /
ENTRYPOINT ["/vault-kubernetes-kms"]
