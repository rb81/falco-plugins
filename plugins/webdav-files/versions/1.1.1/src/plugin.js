/*
---
id: webdav-files
name: WebDAV files
version: 1.1.1
adapter: files
backend: webdav
purpose: Provide fixed file operations in one host-approved HTTPS WebDAV collection.
author: Rakan Brahedni
author_url: https://github.com/rb81
published: "2026-12-20"
licence: MIT
permissions:
  helpers: []
settings:
  - name: root_url
    label: Server address
    help: Your WebDAV server, for example webdav.example.com. Add a folder after it (webdav.example.com/Files) to use only that folder. Some providers start in a read-only top level and give a separate address for your own files (for FastMail, use myfiles.fastmail.com).
    type: url
    required: true
  - name: username
    label: Username
    type: string
  - name: password
    label: Password
    type: secret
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
