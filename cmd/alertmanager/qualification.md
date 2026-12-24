# Native VMAlert waits

Opt-in, single owner only. Leave both flags absent on existing installations.
Do not switch an existing legacy persistence installation until all old obligations
are reconciled. Never mount a shared writable volume across owners.

## First installation

Fence all writers. Provision separate trusted mounts with absolute, clean paths.
Use a read-only configuration directory and an empty data/qualification directory,
both mode 0700, owned by the process account. Provision the image’s /data root without its default group-write bit before enrollment. The data root must prohibit group
and other writes. Keep mounts and files stable during startup. Use regular files,
no symlinks. Mount the dedicated pins directory (0700 with 0600 records for a single UID, or 0750 with 0640 records for a shared group) read-only here and writable only for the fenced publisher. Never share the credential directory with the publisher. Provide pins/expected.json from the independent publisher. Example for
an empty site/vm/infra binding, using compact Go JSON with optional final LF

```json
{"Confirmed":{"Scope":"site","Producer":"vm","Group":"infra","Revision":0,"RequestID":"","Digest":"337da9d3805093dccf1534ae8d444642b008e1ded15ea618e6549b8e6cba8254"},"Pending":null}
```

Run once offline with the legacy persistence key flag omitted.

```sh
NATIVE_QUALIFICATION_ALLOWED=false alertmanager --cluster.listen-address= \
  --storage.path=/data --oscar.qualification-dir=/run/qualification \
  --oscar.initialize-qualification
```

The command creates /data/qualification/waits.db and exits. If interrupted,
preserve the directory. Never erase or reinitialize it in place. With writers
still fenced, restore a verified matching backup, or provision a different
empty volume only after verifying this is a clean first installation.

## Startup and edits

Omit the initialization flag on restart. Keep the other flags. Provide address
(private IP literal with port), tls.crt and tls.key (PEM, each at most 128 KiB),
token, publisher.key and reader.key (independent random secrets, 32–256 printable
ASCII characters without spaces, optional final LF). Restrict access to the
private listener. Set NATIVE_QUALIFICATION_ALLOWED explicitly to false or true.
Leave it false until the publisher, source routing and operational checks are ready.
The provisional limit is 65,536 entries. Capacity needs load qualification.

Before each edit, the publisher must durably replace pins/expected.json atomically
with the last confirmed receipt and the exact proposed next receipt in Pending.
Use the same binding, next revision, fresh canonical UUID and expected content
digest. Serialize edits. After authenticated confirmation, atomically promote
the new receipt to Confirmed and clear Pending. On a lost reply, retain both
until reconciled. An authorized replacement appends to Alternatives after Pending, preserving
each earlier candidate. Omit Alternatives when empty. At most eight distinct
attempts may compete for the next revision. Startup accepts only the confirmed
receipt or an exact recorded candidate.
A mismatch can block the whole process. Never copy the database receipt into
the external record to bypass the check. Shared mount provisioning and live
source cutover are separate prerequisites.
