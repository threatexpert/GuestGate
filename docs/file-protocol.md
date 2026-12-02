# GuestGate file protocol

The desktop user chooses a VM and opens its file manager. The guest user runs the downloaded Python or PowerShell client. It shares `C:\` on Windows or `/` on Linux by default. The guest user can set a different shared folder with `--folder` in Python or `-Folder` in PowerShell. All file paths in the protocol are relative to that folder, and file operations use the guest user's filesystem permissions.

## Connection and authentication

The selected VM's virtual gateway handles three temporary TCP ports in its userspace network stack. Two serve script attachments at `http://gateway-ip:port`, with a different port for each language. A GET of `/` on the PowerShell port returns `guestgate-files.ps1`. The same request on the Python port returns `guestgate-files.py`. The third port accepts the file protocol. The guest initiates the download and the file connection. An unused invitation expires five minutes after opening the dialog.

Each script download issues a random bearer token. The script embeds the file-protocol address, port and token for that invitation. Explicit command-line parameters can override these defaults. Possession of the downloaded script authorizes one connection. The desktop and the download URL do not display the token.

The first successful GET on either download port consumes the invitation’s single download, including a GET from the guest browser. After the gateway writes the complete response, both download URLs expire and the guest can use the embedded token. A HEAD request, an unknown path or a failed gateway write leaves the download available. A competing GET receives a conflict response. If the guest loses the downloaded file, close File manager and open it again for fresh download URLs.

The file connection uses LF-terminated UTF-8 JSON headers up to 128 KiB including the delimiter. File chunks in either direction follow their header as a length-delimited binary body. The guest sends its greeting within 15 seconds.

| Sender | Frame | Effect |
| --- | --- | --- |
| Guest | `{"op":"hello","token":"<credential>"}` | Present the script credential |
| Gateway | `{"op":"ready"}` | Accept the authenticated connection |
| Gateway | `{"op":"denied"}` | Reject an invalid credential and close the socket |

The gateway compares the received token against the current credential and consumes it when it selects the socket. It closes other pending sockets. A failed attempt leaves the valid credential available. Hiding File manager preserves the invitation and its original expiry while waiting for a guest. Once authenticated, hiding it preserves the connection and any active transfers. The desktop can restore the same view for that VM. Explicitly closing File manager, ending its forwarding session or losing the authenticated connection releases open transfers. Opening a new file session issues a fresh invitation.

## File operations

After authentication, the gateway assigns each request a positive integer `id`. Each guest response echoes that ID. Several requests may be outstanding, and the gateway matches replies by ID in any order. Control replies with unknown IDs are discarded. An unsolicited binary body closes the connection. An operation error has the form `{"id":7,"error":"message"}`. A successful acknowledgement can consist of the ID alone.

| Operation | Request fields | Success response fields |
| --- | --- | --- |
| `list` | `path`, optional `cursor` | `entries`, optional next `cursor` |
| `readOpen` | `path`, `transfer` | `size` in bytes |
| `read` | `transfer`, `offset`, requested `size` | `encoding:"raw"`, exact byte `size`, optional `eof` and binary body |
| `writeOpen` | `path`, `transfer`, expected final `size` | Acknowledgement for a new staged file |
| `write` | `transfer`, `offset`, exact byte `size`, `encoding:"raw"` and binary body | Acknowledgement after writing the chunk |
| `finish` | `transfer` | Acknowledgement after closing a completed read or publishing a completed write |
| `abort` | `transfer` | Acknowledgement after releasing the handle and removing any staged upload |
| `delete` | `path` | Acknowledgement after deleting one regular file or empty directory |

An empty or omitted listing path names the selected folder. Child paths use slash-separated components. Endpoints reject absolute paths, empty interior components, dot components, backslashes, colons and control characters. Clients exclude entries which cannot be represented. Directory cursors belong to their connection and directory, and the desktop follows them forward. Each page contains at most 64 entries. Each entry carries `name`, `kind` (`file`, `dir`, `link` or `other`), `size` in bytes and `modified` in Unix seconds. An empty cursor marks the end of the listing.

A transfer ID is a host-assigned opaque string of up to 128 ASCII letters, digits, hyphens or underscores.

A host `write` header and a successful guest `read` reply each carry `"encoding":"raw"` and a byte count `size` of up to 512 KiB. Exactly that many original file bytes follow the header's LF delimiter. The next header starts immediately after the body. A zero-length read reply must set `"eof":true`. A write body must contain at least one byte.

The gateway accepts a download body only for a read ID that it issued, up to the amount it requested. It drains an already authorized late response after cancellation so other transfers can continue. Invalid lengths, unknown binary encodings, unexpected binary bodies and truncated bodies close the connection. An incomplete body has a 15-second read deadline.

Offsets start at zero and advance by the number of bytes transferred. The caller waits for each chunk's acknowledgement before issuing the next chunk of that transfer. Small bounded chunks allow directory requests to run between them. The desktop computes progress and speed from acknowledged uploads or bytes written locally.

A request has a 20-second gateway timeout. A late reply cannot complete a later request. On failure or cancellation the desktop attempts to abort the transfer. A disconnect closes guest handles, and incomplete files are not published. The protocol supports fresh transfers only. To download a file, the desktop user selects a local destination and the host explicitly requests each chunk. Local destination paths never appear in the protocol. Both bundled clients and the desktop publish completed files without replacing an existing destination.
