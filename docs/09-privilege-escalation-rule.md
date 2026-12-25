# Part 9 - Detecting Backdoor Account Creation (Privilege Escalation)

## Goal
Write a second custom correlation rule from scratch, this time with less hand-holding, to detect a classic post-compromise move: an attacker creates a new local account and immediately adds it to the Administrators group, to keep access even if the originally-compromised account gets locked down.

## Finding the stock rules to build on
Rather than guessing rule IDs, searched Wazuh's own ruleset for the relevant Windows event IDs:
```bash
sudo grep -rl "4720" /var/ossec/ruleset/rules/
sudo grep -B 5 -A 5 "4720" /var/ossec/ruleset/rules/0580-win-security_rules.xml
```
Picked `0580-win-security_rules.xml` specifically because it's the same file rule 100100 was already built on (Part 6) - it matches our actual log source (Windows Security log via the agent's eventchannel), unlike other matching files that turned out to be for unrelated products (Microsoft cloud auth, Fortinet, etc.).

Found:
- **Rule `60109`** (level 8) - fires on event 4720, "User account enabled or created"
- **Rule `60144`** (level 5) - fires on event 4732, "Security Enabled Local Group Member Added"

## The rule
```xml
<rule id="100101" level="13">
  <if_matched_sid>60109</if_matched_sid>
  <if_sid>60144</if_sid>
  <description>An account was created and was added to Administrators group</description>
  <mitre>
    <id>T1136</id>
  </mitre>
  <group>account_changed,privilege_escalation,attack,</group>
</rule>
```
Same pattern as rule 100100: "did an earlier event fire" (`if_matched_sid`) plus "does the current event independently match" (`if_sid`). Level 13 - a notch above rule 100100's 12 - on the reasoning that an attacker creating a backdoor account for persistence represents a more advanced, further-along stage of compromise than the initial brute-force break-in itself.

## Mistakes caught along the way
- Initially used the raw Windows Event IDs (`4720`, `4732`) directly inside `if_matched_sid`/`if_sid` instead of the Wazuh rule IDs (`60109`, `60144`) that wrap them - the same category of mistake as the `<id>` vs `<if_sid>` confusion from Part 6, just recurring in a new spot.
- Typo'd `60144` as `60154` on a later pass - caught by re-checking against the actual grep output rather than trusting memory.
- First MITRE mapping (`T1484`, Domain Policy Modification) didn't actually fit - swapped to the correct one, `T1136` (Create Account).
- Copied the `<group>` tag from rule 100100 without checking it still made sense - `authentication_success` doesn't apply here, since no logon is involved; changed to `account_changed,privilege_escalation,attack,`.

## A field-naming gap, found and deliberately left open
Tried to tie the two events together with `<same_field>` on the account's SID, the way rule 100100 used the shared IP address field. Checked the raw event data and confirmed the SID *is* consistent across both events (4720's `targetSid` and 4732's `memberSid` hold the same value for the same account) - but they're stored under **different field names**, and Wazuh's `<same_field>` only matches identical field names across events. Using 4732's own `targetSid` instead doesn't work either, since in that event `targetSid` means the *group's* SID, not the account's - a field name that means different things depending on which event it appears in.

The correct fix would be a custom decoder that re-extracts `memberSid` under a new, non-colliding field name, so `same_field` has something it can actually compare. Decided not to build that for this rule: the current version already fires correctly and for the right reason, and the gap (it doesn't prove the *same* account triggered both events, just that both things happened close together) is small and clearly documented rather than silently present. Noted here as a known next step rather than treated as finished-and-perfect.

## Evidence
![Finding the stock rule definitions via grep](../images/09-rule-grep-discovery_1.png)
![Finding the stock rule definitions via grep](../images/09-rule-grep-discovery_2.png)
![Rule 100101 firing on the real test](../images/09-rule-fired.png)
![Raw event data confirming the SID match across 4720 and 4732](../images/09-sid-match-confirmed_1.png)
![Raw event data confirming the SID match across 4720 and 4732](../images/09-sid-match-confirmed_2.png)

## Result
Rule `100101` fires correctly when a new local account is created and then added to the Administrators group, tagged to MITRE T1136. Built independently this time, with the stock-rule lookup, field verification, and severity/grouping decisions all made and corrected without being handed the answer - the actual process a junior analyst would go through writing a new detection on the job.
