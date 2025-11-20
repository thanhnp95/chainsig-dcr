# Build wasm file
```bash
GOOS=js GOARCH=wasm go build -o dcr.wasm .
```
Then you can use the generated `dcr.wasm` file and `wasm_exec.js` file to copy and use. wasm_exec.js is located at: `$(go env GOROOT)/misc/wasm/wasm_exec.js`