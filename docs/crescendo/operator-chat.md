# Control or watch the same PVEM chat

**Workspaces preview7 · transitional operator channel.** Crescendo can present the coordinator's existing Claude Code or Codex terminal. The running process belongs to PVEM's disposable cluster VM. Local Docker AI sessions remain separate. A monitoring device, local MCP client, sandbox model or secondary client receives no operator authority.

## What still requires setup

An administrator must first approve the coordinator, its managed sandbox configuration and a named operator. Verify the coordinator's Ed25519 host fingerprint independently, pin the operator route and require hybrid SSH with that individual's existing identity. Keep the private key out of device exports and automation. The [coordinator CLI](../../packaging/build-deb.sh) must forward `pvem chat` to Workspaces. The installed [AI launcher](../../pvem_ai.py) must support `session`, `--node` and `--handoff`. Check the actual builds before use. Preview6 lacks watch. No downgrade from failed viewing to control is safe.

This path still requires a separate named Linux login, an audited login UID, a PTY, tmux, an unexpired protected context listing that operator and existing site authority for sudo on start. A site may prompt the operator for authentication or approval in the terminal. The coordinator needs working provider enrollment and a session lifecycle that survives disconnects. Workspaces does not supply these prerequisites. No second coordinator terminal is required by the chat picker. Initial capacity pairing alone cannot deliver the requested single-enrollment experience.

## Fixed operator actions

Use the host UI to select an action. The commands below describe the interface to the coordinator. Never offer a free-form remote command field.

| Action | Coordinator command | Effect |
| --- | --- | --- |
| List | `pvem chat list` | Show current managed session names and attachment state for this login and permitted context revisions. |
| Start | `pvem chat start CONTEXT claude` or `pvem chat start CONTEXT codex` | First review operator, site, node, workspace, environment, stack, change, provider and disposable VM creation in Crescendo. Submit once. The CLI itself initiates the operation without a second confirmation. If the result is unknown, inspect existing sessions and reconcile before any new start. |
| Watch | `pvem chat watch` | Choose a number on the server or press Return to cancel. View an attached or detached chat. Close with q, Ctrl-C or by closing the viewer. |
| Take control | `pvem chat attach` | Review the named operator and exact scope, then select a detached session number. Return cancels. Never send a session name from the app. The legacy CLI still accepts a full session name. |

The [chat helper](../../crescendo/chat.py) checks the current operator and context revision again after selection. The AI launcher checks site, node and remaining lifetime before VM creation, limits lifetime and rechecks context during chat. Watches revalidate the grant and the same live single pane before and after each capture. Unexpected commands, a different pane, unavailable metadata or a revoked grant stop viewing. Earlier managed sessions with incompatible metadata may only be resumable.

Watch refreshes sanitized visible text about twice a second. It never attaches a tmux client, forwards input, resizes the controller, requests history or exports a transcript. Colors and other control codes are removed. A smaller viewer can clip the screen. The viewer may still see sensitive text currently displayed. Keep it under the same named human identity.

**Handoff and recovery.** Have the controller explicitly detach with Ctrl-B then d. The VM remains running. Open a fresh attach picker to take control. The server checks for zero attached clients again inside tmux. It never evicts a writer. Loss of SSH can also leave a session detached. That state alone cannot prove intentional handoff. Confirm the previous controller has stopped and explicitly select recovery, with no automatic reconnect. This protects the managed interface. An administrator with independent access to the same Linux account retains the account's underlying powers.

Exit the chat normally to request cleanup. Closing a viewer leaves the chat alone. Closing an SSH window is not proof of cleanup. Verify the outcome after an interruption, revocation or coordinator restart. Do not retry a VM start as a way to reconnect.

## Proposed paired session control · not implemented

The host UI should own routine work after one enrollment. No external terminal, repeated SSH details or routine coordinator-side approval should be necessary for already authorized actions.

1. **Enroll separately within setup.** Offer an explicit VM-session permission, off by default. Bind a distinct app-held operator identity to the individually verified human, approved endpoint and host pin, device, site, node, allowed contexts and providers, rights, expiry and revocable grant revision. Preserve the read key unchanged. No shell, sudo delegation, arbitrary command, backend relay or credential disclosure to AI processes. Save the trusted route once.
2. **Discover and start.** Negotiate a versioned, restricted session service. List only authorized opaque session IDs and status. Require a fresh, short-lived single-use approval in the host UI bound to the exact creation plan, operator, device and request ID. Verify it on the coordinator, record the outcome and deduplicate requests. On timeout query the existing outcome. Never retry creation blindly.
3. **Watch and control.** Separate output-only viewing from the single exclusive controller. Bind all frames to the session and current grant. Accept input, terminal resizes and human approvals only from the current controller. Keep independent site safeguards for privileged actions. Detach releases control without ending the VM. On unexpected loss, fence the old controller before explicit owner recovery. Never seize an attached session.
4. **End and revoke.** Require an explicit end request, track cleanup and show unresolved resources in the UI. Recheck operator, revision and expiry on each operation and during streams. Revocation closes channels, invalidates outstanding approvals and controller rights, and triggers the approved cleanup policy. Audit actor, scope, timestamps and outcomes without terminal content or secrets.

## Evidence boundary

The [protocol tests](../../tests/test_chat.py) exercise the real launcher argument parser with VM creation replaced. The [Linux PTY tests](../../tests/test_crescendo_terminal.py) use real tmux and a harmless local process with simulated login and policy. They cover unchanged process identity, explicit recovery, a competing picker, input isolation, viewer resizing, detachment and revocation. They do not establish app-to-site transport, real operator authentication, provider access or VM creation and destruction.
