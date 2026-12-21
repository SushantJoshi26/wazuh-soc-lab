# Part 6: Custom detection rule

## Goal
Wazuh's rule 60204 flags a burst of failed logons. It does *not* flag a successful logon that follows one — which is the actual sign that a brute-force attack worked. Wrote a custom rule to cover that gap.

## The rule
```xml
<rule id="100100" level="12">
  <if_matched_sid>60204</if_matched_sid>
  <if_sid>92657</if_sid>
  <same_field>win.eventdata.ipAddress</same_field>
  <description>Successful Windows logon following multiple logon failures from the same source IP (possible successful brute force)</description>
  <mitre>
    <id>T1110</id>
  </mitre>
  <group>authentication_success,attack,</group>
</rule>
```
Plain-English version: *if rule 60204 (failure burst) recently fired, AND the current event also matches rule 92657 (a successful logon), AND both share the same source IP — raise a level 12 alert.*

Full file: [`configs/local_rules.xml`](../configs/local_rules.xml).

## Getting there was not a one-shot thing
Three wrong turns, in order, each one actually informative:

1. **First attempt used `<id>^60106$</id>`**, assuming the success event would match Wazuh's generic "successful authentication" rule (60106). It didn't — the event matched a more specific built-in rule, 92657, instead. Wazuh's rule tree gives the alert to the most specific matching rule, not every rule that technically matched along the way.

2. **Second attempt tried `<field name="win.system.eventID">^4624$</field>`** instead, matching the raw decoded event ID directly rather than any specific rule. Confirmed via the event's JSON view that the field path and value were exactly right (`win.system.eventID` = `4624`) — and it still silently didn't fire. Never fully pinned down why; moved on rather than keep guessing.

3. **Tested whether the underlying correlation mechanism even worked**, by stripping the rule down to just `if_matched_sid` + `same_field` with no extra condition. It fired — repeatedly, on every event after 60204 from that IP, which confirmed the correlation itself was sound and the problem was specifically in how I was narrowing it down.

4. **Realized `<id>` doesn't mean what I thought.** It matches a decoded `id` field inside the log data (a program-specific identifier), not "this event also matched rule number X." The correct tag for that is `<if_sid>`, which checks the current event against another rule's own conditions directly. Swapping to `<if_sid>92657</if_sid>` fixed it.

## Evidence
- `images/06-local-rules-xml.png` — the final rule file
- `images/06-custom-rule-fired.png` — rule 100100 firing on the actual attack, correctly tagged to the 4624 event, `192.168.56.30`, `testuser`

## Result
Re-ran the attack (failure burst, then a genuine successful login) and rule 100100 fired exactly once per successful brute-force, on the right event, with no false positives on the failed attempts themselves.

## Note on clocks
While debugging this, Windows' and Kali's clocks initially looked several hours apart in the dashboard. Turned out to be a false alarm — they were just displaying different time zones (Pacific vs. Eastern) while both were correctly synced in absolute time underneath. Worth checking properly with a UTC conversion before assuming clock drift, since a SIEM's correlation and timeline features depend entirely on consistent timestamps across hosts.
