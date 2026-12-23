# Getting started: encrypt a file in five minutes

*Українською: [getting-started-uk.md](getting-started-uk.md).*

`uacrypt` is a small program that locks a file so only the right person can open it. It uses the
Ukrainian state encryption standards (DSTU). No programming knowledge is needed: you type a few
short commands into a terminal window, and this page shows each one.

> **Before you start.** `uacrypt` has not had an independent security audit yet. Keep a copy of
> anything important somewhere safe. If you forget your passphrase, **nobody can open the file -
> not you, not the authors**. There is no "reset password".

## 1. Download

Open the [latest release page](https://github.com/user137/uacrypt/releases/latest) and download the
file for your computer:

| Your computer | File to download |
|---|---|
| Windows (most PCs and laptops) | `uacrypt-windows-x86_64.zip` |
| Windows on an ARM processor (Snapdragon, for example) | `uacrypt-windows-aarch64.zip` |
| Mac with an Apple chip (M1, M2, M3, M4...) | `uacrypt-macos-aarch64.tar.gz` |
| Linux on an ordinary PC | `uacrypt-linux-x86_64.tar.gz` |

Unpack it (on Windows: right-click the file, **Extract All...**). You get a folder with the
program in it, `uacrypt.exe` on Windows or `uacrypt` on Mac and Linux. Put the files you want to
encrypt in that same folder - it keeps the commands short.

Older Intel Macs and Raspberry Pi have no ready-made download yet; see
[Installing](CLI.md#installing) for building it yourself.

## 2. Open a terminal in that folder

Double-clicking `uacrypt.exe` does nothing useful - a window flashes and closes. The program is
used from a terminal:

- **Windows 11:** open the folder, right-click an empty spot, **Open in Terminal**.
  (Windows 10: hold **Shift**, right-click, **Open PowerShell window here**.)
- **Mac:** open the **Terminal** app, type `cd ` (with a space), drag the folder into the window,
  press **Enter**.
- **Linux:** right-click inside the folder, **Open in Terminal**.

Check that it works - type this and press **Enter**:

| Windows | Mac and Linux |
|---|---|
| `.\uacrypt.exe --version` | `./uacrypt --version` |

You should see a line starting with `uacrypt` and a version number. The `.\` (or `./`) at the
start means "the program in this folder"; every command below starts with it. If a Mac says the
program "cannot be opened", run `xattr -d com.apple.quarantine uacrypt` once and try again.

## 3. Lock a file with a passphrase

Say the file is `report.pdf`. On Windows type (on Mac and Linux write `./uacrypt` instead of
`.\uacrypt.exe`, here and below):

```
.\uacrypt.exe encrypt --passphrase --in report.pdf --out report.pdf.enc
```

If a file name has spaces, put it in double quotes: `--in "October report.pdf"`.

It asks `Passphrase:` and then `Repeat passphrase:`. **Nothing appears on the screen while you
type** - that is on purpose, so nobody can read it over your shoulder. Type it and press
**Enter**. It takes about a second.

You now have `report.pdf.enc`, the locked copy. You can send it by email, put it on a USB stick or
in the cloud. Without the passphrase it is unreadable. The original `report.pdf` is still there:
delete it yourself if you no longer need the unlocked copy.

A good passphrase is several ordinary words that only you would put together, such as
`green tram under the bridge at seven`. Tell it to the other person by phone or in person - never in
the same email as the file.

## 4. Open it again

```
.\uacrypt.exe decrypt --in report.pdf.enc --out report-opened.pdf
```

It asks `Passphrase:` once. If the passphrase is right, `report-opened.pdf` appears, exactly the
same as the original. If it is wrong - or someone changed the locked file on the way - you get an
error and no file is written, so you are never handed a damaged or forged copy.

## 5. Send a file that only one person can open

A passphrase has to reach the other person somehow. With a **key pair** there is nothing secret to
pass on. The person who will *receive* files does this once:

```
.\uacrypt.exe box-keygen --out my.key
.\uacrypt.exe box-pubkey --key my.key --out my.pub
```

`my.key` is their **secret** key: they keep it, never send it, and keep a backup (lose it and
files sent to them cannot be opened). `my.pub` is their **public** key: a single line of text they
can send to anyone, even publicly.

Anyone who has `my.pub` locks a file for them:

```
.\uacrypt.exe box-seal --key my.pub --in report.pdf --out report.pdf.box
```

and only the owner of `my.key` can open it:

```
.\uacrypt.exe box-open --key my.key --in report.pdf.box --out report-from-box.pdf
```

## 6. Sign a file

> **This is not a qualified electronic signature (KEP)** from Diia or a trust service provider. It is
> not accepted for documents sent to government bodies, and KEP keys (`Key-6.dat`, `.jks`, `.pfx`) do
> not work here.

A signature does not hide a file. It proves two things: the file comes from you, and not a single
byte of it has changed since you signed it. Once, make yourself a signing key pair:

```
.\uacrypt.exe sign-keygen --out my-signing.key
.\uacrypt.exe sign-pubkey --key my-signing.key --out my-signing.pub
```

`my-signing.key` is **secret**: only you sign with it, so never send it, and keep a backup.
`my-signing.pub` is **public**: give it to whoever will check your files.

Sign a file:

```
.\uacrypt.exe sign --key my-signing.key --in report.pdf --out report.pdf.sig
```

Send `report.pdf` together with `report.pdf.sig`. The recipient checks the signature with your
public key:

```
.\uacrypt.exe verify --key my-signing.pub --in report.pdf --sig report.pdf.sig
```

`Signature OK` means the file comes from the owner of `my-signing.key` and is unchanged. If the
file was changed by even one letter, or the signature or key is the wrong one, you get the error
`signature does not verify`.

The recipient should get your public key from you by a trusted route, for example in person, not
in the same email as the file: otherwise a forger could send their own key along with a forged
file.

## Good to know

- **Folders.** The program encrypts one file at a time. To encrypt a folder, make a `.zip` of it first.
- **A key file is plain text.** Whoever reads it can open your files. Do not keep it in a shared or
  cloud folder, and encrypt a backup copy with a passphrase: `encrypt --passphrase`.
- **A decrypted file** can be read by everyone with access to the folder you saved it in.
- **`hash` computes Kupyna-256, not SHA-256.** It never matches a SHA-256 sum shown on a website.

## When something goes wrong

| Message (beginning) | What it means | What to do |
|---|---|---|
| `wrong passphrase, or --in was changed after it was encrypted` | The passphrase is wrong, or the file was damaged or altered | Check the passphrase (keyboard language, Caps Lock); get a fresh copy of the file |
| `... only uacrypt sign output can be checked, not a KEP signature` | You were sent a qualified signature (`.p7s`, `.asice`), not a `uacrypt` one | Check it at [czo.gov.ua](https://czo.gov.ua/verify) |
| `... is a ZIP-based file` / `... looks like a .p7s` | `uacrypt` did not encrypt this file | Open it with the program it was made for |
| `... KEP keys (Key-6.dat, .jks, .pfx) are not supported` | You gave a qualified-signature key | This program works only with its own keys; for a qualified signature use Diia or your provider's site |
| `box-open: authentication failed` | The file was not encrypted for your key, or it was changed | Ask the sender to encrypt it again with your `.pub` file |
| `... was encrypted with a key file, not a passphrase` | The file was encrypted with a key file, not a passphrase | Ask the sender for a passphrase instead, or for the key |
| `unexpected argument: ...` | A file name has spaces and is not in quotes | Put the name in double quotes: `"October report.pdf"` |
| `the two passphrases do not match` | The two passphrases you typed differ | Run the command again |
| `... already exists - pass --force to replace it` | A file with the `--out` name is already there | Pick another name, or delete the old file first |
| `... cannot find the file specified` / `No such file or directory` | There is no file with that name in this folder | Check the spelling; the file must be in the folder the terminal is in |
| `... is a box secret key ... but box-seal needs a box public key` | You gave the secret key where the public one goes | Use the `.pub` file for `box-seal` |
| `signature does not verify` | The file was changed after signing, or the signature or key is the wrong one, or `uacrypt` 0.9.0 or older made the signature | Ask the sender for a fresh copy of the file and signature; check the key is their `.pub` |
| `... is a signing key ... but verify needs a verifying key` | You gave the secret signing key where the public one goes | Use the `.pub` file for `verify` |
| `cannot ask for the passphrase inside mintty` / `no terminal to ask for the passphrase on` | The program cannot show the passphrase prompt here (for example in Git Bash) | Use Windows Terminal, PowerShell or cmd |
| `'uacrypt' is not recognized` / `command not found` | The terminal is not in the program's folder, or `.\` / `./` is missing | Go back to step 2 |

## Next steps

- Checksums and every other command: [the full command reference](CLI.md).
- Making sure your download is genuine: [Verifying a downloaded release](CLI.md#verifying-a-downloaded-release).
- Found a security problem? Report it privately:
  [report a vulnerability](https://github.com/user137/uacrypt/security/advisories/new).
