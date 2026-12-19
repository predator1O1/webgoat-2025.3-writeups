# Insecure Deserialization

**Category:** A8 Software and Data Integrity Failures
**WebGoat Lesson:** Insecure Deserialization

## Objective

The lesson hands the client a Base64-encoded, serialized Java object (a "token") and asks you to modify it so that, once the server deserializes it, the resulting object causes the page response to be delayed by **exactly 5 seconds**. The server trusts the incoming token completely and deserializes it with no integrity check on its contents.

## Vulnerability

This is **CWE-502: Deserialization of Untrusted Data**. The application accepts a serialized Java object from the client, decodes it, and passes it straight into `ObjectInputStream.readObject()` without verifying that it hasn't been tampered with or forged. Native Java serialization encodes the full internal state of an object — including private fields — in a format that's easy to parse and, if you have (or can reconstruct) the class definition, just as easy to rebuild from scratch. Since the server never signs or validates the byte stream, any client that can produce a structurally valid serialized object of the expected class can control every field on it — including fields the application never intended to expose, like an internal "task" and its "action," and a timestamp meant only for server-side bookkeeping.

## Exploitation Steps

1. Opened the lesson. The task gives a serialized token and asks to delay the response by exactly 5 seconds.

   ![Lesson overview — Insecure Deserialization task](../assets/a8-software-data-integrity-failures/insecure-deserialization/01-lesson-overview-insecure-deserialization-task.png)

2. As a baseline, resubmitted the original token unmodified through Burp. The server rejected it with `"lessonCompleted":false` and the feedback *"The serialization id does not match. Probably the version has been updated. Let's try again."* — confirming the server deserializes whatever class it's given and complains based on internal state rather than raw bytes, which pointed toward needing to build a fresh object of the correct class rather than patch the existing token in place.

   ![Burp Proxy — baseline replay rejected, version mismatch](../assets/a8-software-data-integrity-failures/insecure-deserialization/02-burp-proxy-failed-attempt-version-mismatch.png)

3. WebGoat is open source, so the backing class for this lesson — `org.dummy.insecure.framework.VulnerableTaskHolder` — is publicly available in WebGoat's own source tree. In a Kali terminal, created a working directory (`~/webgoat-lab`) and wrote out that class by hand with `nano`, matching the real field layout: `taskName` (String), `taskAction` (String), `requestedExecutionTime` (`LocalDateTime`), a `serialVersionUID` of `2L`, and a constructor that sets `requestedExecutionTime = LocalDateTime.now()`.

   ![Kali terminal — Java version check and VulnerableTaskHolder.java creation](../assets/a8-software-data-integrity-failures/insecure-deserialization/03-kali-terminal-create-vulnerabletaskholder.png)

4. Reviewed the class source: it implements `Serializable`, so any instance of it can be serialized and deserialized freely as long as the `serialVersionUID` matches what the server expects.

   ![VulnerableTaskHolder.java source in Mousepad](../assets/a8-software-data-integrity-failures/insecure-deserialization/04-vulnerabletaskholder-java-source.png)

5. Moved the file into the correct package path (`src/org/dummy/insecure/framework/VulnerableTaskHolder.java`) so it would compile under the right package name — this matters because Java serialization embeds the fully-qualified class name in the stream, and it has to match exactly what the server expects to deserialize.

   ![Terminal — moving the file into its package path](../assets/a8-software-data-integrity-failures/insecure-deserialization/05-terminal-package-structure-move-file.png)

6. Compiled the class with `javac -d out src/org/dummy/insecure/framework/VulnerableTaskHolder.java`, confirmed the `.class` file landed in the right package directory under `out/`, then created a second file, `GeneratePayload.java`, to build and serialize a forged instance.

   ![Terminal — compiling VulnerableTaskHolder and starting GeneratePayload.java](../assets/a8-software-data-integrity-failures/insecure-deserialization/06-terminal-compile-and-create-generatepayload.jpg)

7. `GeneratePayload.java` constructs `new VulnerableTaskHolder("delay", "sleep 5")`, serializes it with `ObjectOutputStream` into a `ByteArrayOutputStream`, then Base64-URL-encodes the resulting bytes (no padding) — reproducing exactly the token format the lesson expects.

   ![GeneratePayload.java source in Mousepad](../assets/a8-software-data-integrity-failures/insecure-deserialization/07-generatepayload-java-source.png)

8. **First attempt failed** on a hidden validation check: the server rejects tokens whose `requestedExecutionTime` falls outside a roughly 10-minute window of "now," and the Kali VM's system clock was running in a different timezone than the WebGoat Docker container. Checked the container's actual time with `sudo docker exec <container> date`, found it was running `Europe/Berlin` (CET) while the generating JVM used the host's local timezone — a 6-hour-plus offset that pushed the embedded timestamp outside the server's acceptance window. Regenerated the payload forcing the JVM to the container's timezone: `java -Duser.timezone=Europe/Berlin -cp out GeneratePayload`, which printed a fresh Base64 token.

   ![Terminal — checking container timezone via docker exec and regenerating the token](../assets/a8-software-data-integrity-failures/insecure-deserialization/08-terminal-docker-timezone-check-and-token-generation.png)

9. Submitted the freshly generated, correctly-timestamped token as `token=<value>` to `POST /WebGoat/InsecureDeserialization/task` in Burp Repeater. The server deserialized it, ran the embedded `"sleep 5"` action, delayed the response by 5 seconds, and returned `"lessonCompleted":true` with *"Congratulations. You have successfully completed the assignment."*

   ![Burp Repeater — forged token accepted, assignment solved](../assets/a8-software-data-integrity-failures/insecure-deserialization/09-burp-repeater-forged-token-success.png)

## Troubleshooting: Timestamp Validation & Timezone Mismatch

The first forged token was rejected even though its structure and `serialVersionUID` were correct — the server returned a generic failure rather than completing the task.

**Root Cause:** The server-side check validates that `VulnerableTaskHolder.requestedExecutionTime` falls inside a short window (roughly 10 minutes) of the server's own clock. The payload was generated on the Kali VM using the host's local JVM timezone, while the WebGoat instance runs inside a Docker container set to CET (`Europe/Berlin`). The resulting multi-hour offset between the two clocks pushed the embedded `LocalDateTime` outside the server's acceptance window, so the deserialized object looked "stale" even though it had just been created.

**Resolution:** Confirmed the container's real time with:
```
sudo docker exec <container_name> date
```
then forced the payload-generating JVM to use that same timezone:
```
java -Duser.timezone=Europe/Berlin -cp out GeneratePayload
```
A freshly generated token carried a `requestedExecutionTime` that matched the server's clock closely enough to pass validation, and the task completed on submission.

**Key Learning:** Java's `LocalDateTime` stores no timezone or offset information — it's a naive, "wall clock" value. When a value like this is generated on one machine and validated on another, any difference between the two systems' configured timezones (not just clock drift) silently shifts the *meaning* of that timestamp, even though the raw numbers look reasonable. For this kind of client-side payload generation, it's worth explicitly pinning the JVM's timezone to match the target server rather than assuming "local time" is close enough — a class of bug worth remembering outside security testing too, anywhere `LocalDateTime` (rather than `Instant`/`ZonedDateTime`) crosses a machine boundary.

## Why It Worked

- The endpoint deserializes attacker-supplied data directly with no HMAC, digital signature, or other integrity check on the byte stream — nothing stops a client from submitting a token it built from scratch rather than one the server issued.
- The backing class (`VulnerableTaskHolder`) is a plain POJO implementing `Serializable` with no custom `readObject()` validation of its own field values, so any combination of `taskName`/`taskAction`/`requestedExecutionTime` that satisfies the `serialVersionUID` and the timestamp window is accepted and acted on.
- Because the class is part of WebGoat's own open-source codebase, rebuilding a binary-compatible class locally required no reverse engineering — only matching the package name, field layout, and `serialVersionUID` exactly.
- `requestedExecutionTime` is validated only against a loose time window, and `LocalDateTime` carries no timezone context — so a clock/timezone mismatch between the attacker's machine and the server was enough to flip a structurally-valid forged token from accepted to rejected, independent of the serialization attack itself.

## Remediation

- **Never deserialize untrusted data with native Java serialization.** Prefer safe, data-only formats (JSON, Protocol Buffers) for anything that crosses a trust boundary, with strict server-side schema validation.
- If native serialization cannot be avoided, use a **deserialization allow-list** (e.g., `ObjectInputFilter` in modern Java) that rejects any class not explicitly expected, rather than trusting whatever class name arrives in the stream.
- **Sign or MAC serialized tokens** server-side (e.g., HMAC over the byte stream) so a client cannot submit a forged object the server never issued, even if it is structurally valid.
- Treat embedded timestamps as attacker-controlled input, not as trusted server state — if a token's age or execution time matters, derive it from the server side at verification time instead of trusting a value embedded in client-supplied data.
- Keep internal classes used in serialization out of discoverability where possible, and don't assume "the attacker doesn't have the source" as a defense — WebGoat itself demonstrates that open-source backing classes make this trivial.

## References

- [OWASP Top 10 2021: A08 — Software and Data Integrity Failures](https://owasp.org/Top10/A08_2021-Software_and_Data_Integrity_Failures/)
- [CWE-502: Deserialization of Untrusted Data](https://cwe.mitre.org/data/definitions/502.html)
- [OWASP Deserialization Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Deserialization_Cheat_Sheet.html)
- [WebGoat source — `org.dummy.insecure.framework`](https://github.com/WebGoat/WebGoat)
