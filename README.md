# DMARC Report Tool (dmarc-report)

dmarc-report explains DMARC aggregate reports, the XML attachments that mail providers send about
your domain, in plain English. It says who sent mail as you, whether it passed, and what to do.

```text
example.com, Dec 14, 2026 to Dec 16, 2026 (UTC)
9 messages claimed to be from you, reported by Google, Fastmail.
Your policy asks receivers to reject mail that fails.

  CHECK  3 from OldRelay: authenticated by DKIM only; the SPF record for example.com does not list this server; marked as retired
         198.51.100.7, 198.51.100.10
         > Find what still sends through OldRelay, then remove its SPF and DKIM entries from DNS.
  NOTE   1 from 203.0.113.9: failed, probably someone faking your address: the SPF record for example.com does not list this server; no DKIM signature; rejected
         203.0.113.9
  OK     5 from Fastmail: fully authenticated (SPF and DKIM)

1 thing to check.
```

- **OK**: your mail, and it passed.
- **NOTE**: it failed, but there is nothing for you to do.
- **CHECK**: something for you to look at, with a suggestion.

## Usage

Save the attachments from the report emails, then pass the files or a folder of them:

```powershell
dmarc-report ~/Downloads
```

Files can be `.xml`, `.xml.gz` or `.zip`. In a folder, only files with the standard report name
(`receiver!domain!begin!end`) are read, and subfolders are ignored. Several reports are combined
into one summary per domain.

The host names of sending addresses are looked up in DNS. Use `--offline` to skip that; senders
listed only by `hosts` are then not recognized.

## Known senders

List the services that send your mail in `~/.config/dmarc-report.yml`. Without it, a stranger that
passes authentication is not flagged.

```yaml
senders:
  - name: Fastmail
    selectors: [fm1, fm2, fm3]
    hosts: [messagingengine.com]
  - name: OldRelay
    networks: [198.51.100.0/24]
    retired: true
```

Any one match is enough:

- `selectors`: DKIM selectors that sign as your domain. Only valid signatures count.
- `hosts`: the sending server's host name, or a parent domain of it. The name must resolve back to
  the same address.
- `networks`: addresses or networks in CIDR form.

Set `retired: true` for a service you stopped using, to be told if anything still sends through it.

## Security

- **Reports can be faked.** The address that receives them is public in your DNS, and nothing in a
  report proves who wrote it. Before changing DNS because of one, check that the email came from the
  provider it names, or that other providers report the same thing.
- **"Probably someone faking your address" is a guess.** It can also be a service of yours that was
  never set up. Check any source you recognize.
- Report files are treated as hostile: their size is limited, and characters that could control
  your terminal are removed. The tool never changes DNS, and never writes or deletes files.
- Looking up host names sends the addresses in the report to your DNS resolver, and the owner of an
  address may see the query. `--offline` prevents that. The `version` command asks GitHub whether
  there is a newer release.
