# Shell commands used in this lab

| Command | What it does | Where |
|---|---|---|
| `source scripts/env.sh` | Runs the file **in the current shell**, so its `export`s stay set. Running it as `scripts/env.sh` would set them in a child process that exits immediately. | setup |
| `export VAR=value` | Makes a variable visible to the programs you start. | env.sh |
| `$VAR`, `$(cmd)` | Value of a variable; output of a command. | everywhere |
| `cmd1 \| cmd2` | Pipe: the output of `cmd1` becomes the input of `cmd2`. | everywhere |
| `cmd > file` | Write the output to a file (overwrite). `>>` appends. `2>/dev/null` throws away error messages. | scripts |
| `mkdir -p dir` | Create a directory, no error if it exists. | setup |
| `openssl rand 32 > file` | 32 random bytes (256 bits) from the system's CSPRNG, written to a file. `-base64` prints them as text. | keys |
| `cat file` | Print a file. | Part 2 |
| `grep PATTERN files` | Print the lines that match. Options: `-r` recurse into directories, `-a` treat binary as text, `-o` print only the matching part, `-l` print only file names, `-c` count matching lines, `-i` ignore case. | disk-check |
| `wc -l` | Count lines of the input. | disk-check |
| `xxd file \| head` | Hex dump (bytes in hexadecimal + printable characters), first 10 lines. How you look at ciphertext. | Part 4 |
| `strings -a file` | Print the printable text fragments found in a binary file. | wiki |
| `jq` | Query/format JSON: `jq .Metadata` extracts a field, `jq -r` prints raw strings (no quotes). | Parts 2, 4, 5 |
| `base64 < file` | Print a file's bytes as base64. | Part 3 |
| `tail -F file` | Follow a file as it grows. | server-log |
| `rm -rf dir` | Delete a directory recursively, no confirmation. | cleanup |
| `cargo build` / `cargo clean` | Compile the Rust code in `src/` into `target/` / delete `target/`. | setup, cleanup |
