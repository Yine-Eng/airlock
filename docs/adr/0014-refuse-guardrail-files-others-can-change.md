# ADR 0014: Refuse guardrail files that others can change

Status: accepted (M3).

## Context

airlock's guardrails are files. The config names the programs airlock starts. The policy and the
lockfile decide what the agent may call. A file in `decisions/` approves a call, and `requests/`
shows a person what they are approving. Whoever can change one of these controls airlock: at its
next start, or, for a decision, at once.

Until now airlock only recorded each file's SHA-256 in the start record and warned when its own
user could write `decisions/`. `Files.isWritable` was no help here: it answers for airlock's own
user, and the question is who else can change a file. Programs that guard their own settings have
long refused files others can write. SSH's `StrictModes`, which refuses an `authorized_keys` file
when another user could write it or any folder above it, is the model followed here.

## Decision

**What is checked, and when.**

- `serve` checks the config before reading a word of it, because the config names the programs
  airlock starts.
- It then checks the policy, the lockfile, `requests/`, `decisions/` and the audit folder.
- It creates whichever of the folders are missing and checks them again (see "Check, create,
  check again" below).
- It checks `audit.jsonl` and `audit.lock` if they are already there. airlock writes into them
  in place, so they keep whatever permissions an older airlock gave them.
- Each decision file is checked when it is read. One that others could change is ignored with a
  warning, and the call is held again under a new reference: it does not go through.
- `lock` checks the config, the policy, and the lockfile, or the folder it would be written in.

A refusal prints every reason on stderr and exits with code 2. Nothing is created and no upstream
is started.

**Who may change them.** Only these accounts may change a guardrail file:

- the item's owner;
- the user airlock runs as;
- the accounts that run the machine. On Linux and macOS that is root. On Windows it is whoever
  may change `System32`: TrustedInstaller, SYSTEM and Administrators. Their identities are read
  from `System32` itself, so the check works in any Windows language.

Anyone else is a stranger, and a stranger who could change the item causes a refusal.

**Every folder up to the root.** Whoever can rename or replace any folder on the way can swap the
file for their own. The path is followed one name at a time, as the system follows it. Every
folder a name is looked up in is checked, including folders that a symbolic link passes through
before it resolves. On Windows, junctions are found through the folder's real path.

**Linux and macOS: the mode bits.**

- **Write bits.** Write permission for the group or for others is refused. A group may write
  only if the group has the owner's name, which is the usual "private group". If the owner and
  group show as numbers with no names, equal numbers prove nothing, and group write is refused.
- **The sticky bit** (as on `/tmp`) stops users from renaming or deleting what is not theirs.
  It is accepted for the folders above the item. It is not enough for `decisions/` or the audit
  folder themselves, or for the folder a missing item would be created in. In those folders, a
  new file that anyone adds matters.
- **Owners inside a sticky folder.** Anyone can create the next name in a sticky folder before
  airlock does. So the entry directly inside such a folder must belong to root, airlock's user,
  or the config's owner. For the config itself, only root or airlock's user counts.

**Windows: the access list.** An allow entry for a stranger counts only if it carries a right
that matters where the entry sits:

- **On the item:** writing or appending data, deleting it, changing its permissions, or taking
  ownership.
- **On the folder that holds the item** (or would hold it), **and on `decisions/` and the audit
  folder:** the rights above, plus deleting what is inside and adding files or folders. A new
  file there can be the missing item itself, or a decision.
- **Higher up:** only rights that replace something already on the path: deleting what is
  inside, deleting the folder, changing its permissions, or taking ownership. Adding a new file
  two folders up changes nothing on the way to the item.

Some entries need special handling:

- **Ignored:** deleting a drive's root, which cannot be done; deny entries, so the check can only
  be stricter than Windows; and entries that apply only to new files and folders.
- **Refused:** an empty access list, which can let anyone in; and an entry for a stranger whose
  rights Java cannot name, since airlock cannot tell what it allows.

**Check, create, check again.** A folder that does not exist yet is checked through the folder it
would be created in, and nothing is created in a folder that is refused. Once airlock has created
the folders, it checks them again. That catches two things:

- a Windows entry that applies only to new folders, so the approvals folder passed but the
  `decisions/` folder airlock made in it would not;
- a folder someone else created in the meantime.

A folder that is missing again at the second check is refused.

**What airlock creates.** On Linux and macOS, every folder airlock creates gets mode 0755, and
every file 0644, whatever the umask. Each is created with those bits from the start. The umask
can only take bits away, so there is never a moment when others can write. The bits the umask
took are then given back, so the person approving, who may be another user, can still read what
airlock wrote. One class, `NewFiles`, creates all of them: the lockfile, request and decision
files, the audit log and its lock file.

**airlock's own user is warned, not refused.** airlock's user may be the owner, as when you try
airlock as yourself, so files it can change are allowed with a warning. The start record lists
them (`guardrails_writable`, `decisions_writable`). That user is meant to write `requests/` and
the audit folder, so those get no warning. A line on stderr also names who owns each guardrail
file, and anyone else who owns a folder on the way.

**Fixes that do no harm.** Each refusal says how to fix it. The advice never says to `chmod` a
shared sticky folder such as `/tmp`, or to reset a drive root's permissions with `icacls`. Run as
root, either could break the machine. For a folder that would be created in such a place, the
advice is to use a folder only you can write, or to create that folder first.

**No off switch.** A flag to skip the check is what an attacker, or someone in a hurry, would
turn on. Moving the files is always possible.

## Consequences

- Setups that used to start now refuse. Common causes are:
  - a config in a folder anyone can write;
  - a Docker Desktop bind mount, which can show files as mode 0777;
  - a folder created directly under `C:\`, which lets Authenticated Users change it;
  - a Windows Temp folder carrying entries that sandbox tools added.

  The README says how to fix each.
- Exit code 2 now also means unsafe permissions. The message says which.
- airlock's own tests work in private folders: a JUnit temp-folder factory makes them, in the
  system temp folder if airlock accepts it, otherwise in `target/`. Tests copy the example files
  instead of using the checkout in place.
- Decision files written before this change may be ignored, and their calls held again. Deciding
  again writes a file with safe permissions.

## Limits

The check reads what Java shows of a file's permissions, once, at startup. Each decision file is
checked again when it is read. [docs/security.md](../security.md#what-airlock-does-not-protect-against-yet)
lists what it does not see.

## Alternatives considered

- **`Files.isWritable`:** answers for airlock's own user only, not for anyone else.
- **Checking only the file:** whoever can change a folder above it can replace the file.
- **Warning instead of refusing:** a warning on the stderr of a program an MCP client starts is
  easily missed, and the danger is real at once.
- **Making everything private (0600 and 0700):** the person approving is meant to be another user
  and has to read the requests.
- **Checking group membership:** Java offers no portable way to list a group's members. The
  private-group rule needs only names.
- **An off switch, or a list of trusted users in the config:** see above. Whoever can edit the
  config could add themselves.
