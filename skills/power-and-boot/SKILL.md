---
name: power-and-boot
description: Use before you change power, next boot or boot media, and when AMT refuses or cannot be reached.
---

# Power, next boot and boot media with amt-mcp

## Read first

`amt_status` shows the host's power state. Read it before every power or boot change, and again before any retry.

## Power: `amt_power`

- Needs `confirmed` true. Without it the call refuses with `confirmation_required` and sends nothing.
- The default `action` is `restart`, which is graceful: the host's OS is asked to restart.
- Graceful actions: `restart`, `shutdown`, `power_cycle`, `shutdown_hard_graceful`, `power_cycle_hard_graceful`, `power_on`, `sleep_light`, `sleep_deep`, `hibernate`.
- Ungraceful actions never ask the OS, so unsaved work can be lost: `immediate_power_cycle`, `immediate_shutdown`, `hard_power_off`, `hard_power_cycle`, `hard_reset`, `nmi`. Name one only when the operator asked for it. A graceful request that AMT refuses is never turned into a harder one.
- AMT lists the actions it offers now. An action it does not offer is refused with `power_state_not_available`, and the text names the ones it offers. A boot menu offers only `hard_reset` and `nmi`.
- Success returns `applied`, `requested_state`, `graceful`, `return_value` and a readback. `applied` `"unknown"` means see "Sent, outcome unknown" below. A readback of `"unavailable"` is not a failed power action. AMT applies the change asynchronously, so the power state can still show the old value for a moment.

## Next boot: `amt_set_next_boot`

- Sets one boot target. It does not restart the host. Follow it with `amt_power` to take effect now.
- Targets, and nothing else: `bios_setup`, `pxe`, `hard_disk`, `cd_ider`, `floppy_ider`, `diagnostic`, `clear`. Any other target is refused with `boot_target_not_allowed` before anything is sent.
- `clear` cancels a pending request and resets every boot option to its default. Its exact disarm call is not proven on a live device.
- Options that can erase data, reflash firmware, reset configuration or lock the power or reset button act at that boot. Name them only when the operator approves that exact action.
- Needs `confirmed` true, as above.

## Boot media order

1. `amt_ider` `mount` with the ISO path. The image must be a regular `.iso` (or `.img` for floppy) inside the image root.
2. `amt_set_next_boot` with `cd_ider` (or `floppy_ider`).
3. `amt_power` `restart`.
4. After the host has booted, `amt_ider` `unmount`. An unmount that times out with `ider_unmount_timeout` still holds the session: call `unmount` again or read `status`.

An IDE-R session is dropped by AMT after about 60 seconds of silence from the client. While a mount is held and idle, the server sends a keep-alive every 10 seconds. Mounts live in server memory, so a server restart ends them.

## Refused: nothing sent

These are raised before any request to the device leaves. Fix the cause and call again.

- `confirmation_required: ...`: `confirmed` was not `true`.
- `power_state_not_available: ...`: AMT does not offer that action now. Pick one from the list in the text.
- `boot_target_not_allowed`: the target is not in the list above.
- `unknown_device:<key>`: the device is not registered.
- `This call requires the admin bearer token header`: nothing ran. Send the token; never guess one.
- `tls_leaf_unpinned_refused`, `tls_leaf_pin_mismatch`: the device has no pin, or the certificate differs from it. The pin is checked on every connection, so these can also come on a later request of a call whose earlier request was already answered with a 401 challenge; that earlier request was refused and did not run. Check with `amt_devices` `pin_check`. Pin with `amt_device_manage` only after you compare the fingerprint with the AMT firmware setup. A mismatch can mean the certificate changed or another machine holds the address.

## Sent: outcome unknown

A request left, and the device may or may not have acted. Read `amt_status` before any retry, because a retry can repeat the power action.

- `wsman_unreachable:ConnectionRefusedError`: that request was not sent. An earlier request of the same tool call may already have left, as with a boot step (see `completed=`).
- `wsman_unreachable:<ExceptionType>` of any other type (a timeout of 60 seconds, a reset, or another error) that came after a request left: unknown.
- `wsman_bad_status_line`, `wsman_incomplete_read`, `wsman_http_protocol_error:<type>`: the device replied in a way the client could not read, after the request left. Unknown.
- `wsman_unparsable_response`, `wsman_no_body`, `wsman_empty_body:<class[.method]>`: a reply that was empty or unreadable. Unknown.
- `wsman_return_value_missing:<class.method>`: the request was sent and its outcome is unknown.
- `boot_sequence_failed:completed=<steps>:<cause>`: the steps named in `completed` already ran. Read the boot settings, then decide.
- `boot_readback_failed:completed=<steps>:<cause>`: every step ran and the request may be armed. Only the check afterwards failed. Read the boot settings, and do not send it again blind.
- `boot_readback_mismatch:<fields>`: every step ran, and the named flags read back different. Read the boot settings before you retry.
- A power result with `applied` `"unknown"`: the device replied with no return value. The request was sent.

## Answered: the device refused

The device answered, so the request did not run as asked. That holds only when the word stands at the start of the error. After `completed=` it is the cause of a step that failed later. Read status before any retry.

- `wsman_fault:<text>`: the device answered with a SOAP fault.
- `wsman_http_<status>`: the device answered with an HTTP error that is not a SOAP fault.
- `wsman_return_value:<class.method>:<code>`: AMT answered with a non-zero return value.
- `wsman_auth_unsupported_challenge`, `wsman_auth_unsupported_algorithm`, `wsman_auth_unsupported_qop`: the device's login challenge is not one the server can answer. Nothing ran.

## Credential refusal: stop

- `wsman_auth_failed_401`: the device refused the stored credential. The request did not run. Make one attempt only. Never loop, because repeated failures can lock the AMT account. Stop and report that the stored password is wrong or was rotated.
