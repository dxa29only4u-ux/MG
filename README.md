# MG — MEGA Downloader for Gopeed

Experimental standalone JavaScript resolver for public MEGA file links. No Termux or external proxy required by the implementation.

## Install
In Gopeed's extension page, enter:
`https://github.com/dxa29only4u-ux/MG`
Install, then create a task using a public MEGA file link including its key.

## Requirements
Gopeed must support gblob, URL.createObjectURL with a resumable stream factory, fetch response streams, and the JavaScript typed array APIs. Android v2 compatibility has not been verified. Older builds may lack these APIs.

## Limitations
- Public file links only, not folders or authenticated links.
- Experimental AES-CTR decryption and range handling.
- MEGA file MAC verification is not implemented. A successful download does not establish integrity; verify checksums separately.
- Pure JavaScript AES may be slow on mobile.
- Expired download URLs may require resolving the task again.
- No end-to-end Android test yet.

Do not share private MEGA links or keys in issue reports. Report the Gopeed version and error message with secrets removed.

## Development
The AES block primitive was checked against a standard AES-128 test vector. This does not validate the complete downloader.
