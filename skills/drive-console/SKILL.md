---
name: drive-console
description: Use before you look at or type on a managed host's screen, and when a screenshot, mirror or input call fails.
---

# Driving a host's console with amt-mcp

Every step is one tool call. Look, act, look again.

## Routine

1. `amt_screenshot` to see the screen. It takes the host's one KVM session and closes it.
2. `amt_console_input` with `actions` and, when you know what must be on screen, `expect`. Each step is `click`, `text`, `key`, `macro`, `wait` or `secret`. Without `expect`, no screen check runs before the steps. With it, the first frame must show one of the labels, or nothing is typed.
3. Look again only when the call failed, or the screen was still changing when it returned. A successful input result already carries a `screenshot`, so read that first.

Without `confirmed` true, `amt_console_input` sends nothing and says so. The whole step list is checked before any session opens, so a malformed list sends nothing.

## One session per host

AMT allows one KVM session per host. While a display mirror (`amt_mirror_link` with `start`) runs, screenshots and console input share its session. Start a mirror only when the operator wants a live view, and share its URL only with viewers.

- `amt_mirror_link` `status` lists the live mirrors. Read it before you start one.
- `stop` ends the mirror's session for everyone watching it. Stop only a mirror you started.
- An idle mirror keeps its session alive with a no-op key every 60 seconds. AMT still ends the session when no keyboard or mouse input arrives for its device timeout, about 3 minutes measured on a reference device.

## Errors

Read where each word can come from before you retry. A word raised by `amt_console_input` can come after some or all steps were typed, so take a screenshot before any retry and never resend the list blind.

Refused, nothing typed (raised before the session opens or before the first step):
- `screen_not_expected:saw=<label>:expected=<labels>`: the screen shows another label. Take a screenshot and choose the right step list.
- `screen_not_identified:<problem>:expected=<labels>`: the frame could not be read at the first check. Take a screenshot before you retry.
- `secret_step_refused_for_boot_screen:<labels>`: a `secret` step was asked for a boot or firmware screen. Use no `secret` step there.
- `expect_unknown_label`, `expect_needs_a_non_empty_list_of_screen_labels`, `too_many_actions`, `console_input_needs_actions`, `action_<i>_...`, `total_wait_over_30_seconds`: the input is wrong. Fix the list and call again.
- `confirmation_required: ...`: `confirmed` was not `true`.
- `open_no_frame`, `redir_open_timeout`, `redir_start_status_<N>`, `grab_no_frame`, `redir_socket_closed_by_amt`: the session did not open or gave no first frame, so nothing was typed. Read `amt_status` for the power state, wait, then retry once.

Sent or possibly sent, screenshot first:
- `console_input_failed:step_<i>:<kind>`: the engine failed on step `i`. Steps before `i` were typed, and step `i` may be partly typed. Take a screenshot and decide the next step from what shows. Never repeat the whole list.
- A result with `screenshot` null and `screenshot_error`: every step was sent and only the final frame was lost. Take a screenshot. Never resend the list.
- `sol_text_sent_outcome_unknown:<type>` from `amt_sol`: the text may have been sent before the session was lost. Read the console with an empty `text` before you send it again.
- `logoff_sent_outcome_unknown:<type>` from `amt_remote_logoff`: the logoff may have been sent. Take a screenshot first.
- Any other error text from `amt_console_input` that names no word above: it can come after steps. Take a screenshot first.

From `amt_screenshot` the same words (`open_no_frame`, `grab_no_frame`, `redir_socket_closed_by_amt`) also typed nothing, so one retry is fine after a wait.

Other:
- `logon_sent_outcome_unknown:<type>` from `amt_remote_logon`: the password was typed and its result was not seen. Take a screenshot to see whether the host is logged on. Never log on again blind, because repeated failures can lock the account.
- `logon_type_failed` (from `amt_remote_logon`, not this tool): a credential could not be typed. Stop and report to the operator.
- Never retry a failed input call at once with the same steps.
