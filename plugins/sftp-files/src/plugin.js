/*
---
id: sftp-files
name: SFTP files
version: 1.4.0
adapter: files
backend: sftp
purpose: Provide fixed file operations in one host-approved SFTP account root.
author: Rakan Brahedni
author_url: https://github.com/rb81
published: "2026-12-20"
licence: MIT
permissions:
  helpers: []
settings:
  - name: host
    label: Server host
    type: string
    required: true
  - name: port
    label: Server port
    help: Leave blank for the standard port, 22.
    type: integer
    min: 1
    max: 65535
  - name: root
    label: Starting folder
    help: The folder Falco may use, for example /Documents. Leave blank to start at the top of the account.
    type: string
  - name: username
    label: Username
    type: string
    required: true
  - name: password
    label: Password
    type: secret
    required: true
---
*/

async function execute(_request, ctx) {
  return await ctx.files.execute();
}

export default {
  list_files: execute,
  read_file: execute,
  search_files: execute,
  write_file: execute,
  replace_file: execute,
  move_file: execute,
  delete_file: execute,
};
