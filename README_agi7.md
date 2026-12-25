## test
`go test ./...` does not build without the frontend assets in `web/frps/dist` and
`web/frpc/dist`. Either skip them with the `noweb` build tag:
```shell
go test -tags noweb ./...
```
or use `make gotest`, which adds the tag when the assets are missing.

## build nvr frpc
```shell
env GOOS=linux GOARCH=arm GOARM=7 go build -v -o frpc ./cmd/frpc
```

## build frps for linux
```shell
env GOOS=linux GOARCH=amd64 go build -v -o frps ./cmd/frps
```
