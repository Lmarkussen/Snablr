# Snablr go-smb2 maintenance copy

This directory is a maintained source copy of `github.com/hirochachacha/go-smb2`
version 1.1.0, based on upstream commit
`82da9adcf15307deb147fbe4a0732d0e0b657e2c`.

It contains the reviewed generic authentication-mechanism/session-setup change
and asynchronous SMB response handling change required by Snablr, and a
read-only `File.OpenStat` accessor that returns the file information from the
open response without another request. Directory listings and file information
queries limit their response buffer to the credits actually loaned: a
partial loan (other requests holding credits) previously sent a buffer
larger than its credit charge, and Windows reset the connection. A failed
request returns its loaned credits only when no response arrived: a
response with an error status (such as STATUS_NO_MORE_FILES at the end of
every directory listing, or access denied, which is reported as
os.ErrPermission) already granted credits, and returning the loan as
well overstated the credits available to concurrent requests. Requests with a
fixed credit charge of one (negotiate, session setup, tree connect and
disconnect, close, logoff) now take that credit from the balance like all
other requests; they used to be sent without it while their responses still
granted credits. Error responses with error contexts (SMB 3.1.1) are
accepted when the last context is not padded to 8 bytes, as Windows sends
them: a reply such as STATUS_STOPPED_ON_SYMLINK for a directory junction was
rejected as a broken response. Share enumeration can also request level 2
(`Session.ListSharePaths`), which returns each share's local path to
administrators; the request now selects the container that matches the
requested level.

Anonymous (null session) and guest logons are supported. An `NTLMInitiator`
without user name, password or hash sends an anonymous AUTHENTICATE message
as Windows and Samba clients do: empty LM and NT responses, the session key
exchanged under the anonymous Z(16) base key, and a MIC (Windows rejects the
Z(1) LM response variant with STATUS_INVALID_PARAMETER). Windows and Samba
grant such a logon without setting SMB2_SESSION_FLAG_IS_NULL, so the client
marks the session as a null session itself and never signs it. Guest and null
sessions are no longer refused when the server requires signing, and unsigned
SESSION_SETUP responses are accepted when they report a failure (which
carries no session) or grant a guest or null session; a failed logon on a
server that requires signing therefore reports its status (for example
STATUS_LOGON_FAILURE) instead of "signing required". `Session.IsGuest` and
`Session.IsAnonymous` report how the session was granted. The upstream
BSD 3-Clause license and copyright notice are preserved in `LICENSE`.

The changes were implemented independently from SMB protocol semantics. This
directory physically vendors upstream implementation source; no go-smb2
implementation code was copied or adapted into Snablr-owned application
packages. The local modifications to this vendored copy are described above
and in the relevant source comments/tests.
