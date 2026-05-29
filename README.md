# Kernel Secure Coding — Superpowers Skill

A Superpowers-compatible skill for writing secure Windows kernel drivers and analyzing BSOD crash dumps.

## What It Does

- Systematic methodology for Windows kernel driver development
- Secure IOCTL implementation patterns (input validation, METHOD_NEITHER probing)
- Crash dump analysis workflow with WinDBG
- Memory and pool management best practices
- Process/object protection using ObRegisterCallbacks

## Installation

### Claude Code

```
/plugin marketplace add obra/superpowers-marketplace
/plugin install superpowers@superpowers-marketplace
```

Then copy this skill to your skills directory:

```bash
mkdir -p ~/.claude/skills/kernel-secure-coding
curl -sL "https://raw.githubusercontent.com/YourprofiIe/kernel-secure-coding/main/SKILL.md" \
  -o ~/.claude/skills/kernel-secure-coding/SKILL.md
```

### OpenCode

```bash
mkdir -p ~/.opencode/skills/kernel-secure-coding
# Download SKILL.md to this directory
```

## Files

```
kernel-secure-coding/
├── SKILL.md                    # Main skill (required)
├── README.md                   # This file
├── reference/
│   └── windbg-commands.md     # WinDBG command reference
└── scripts/
    └── analyze-dump.ps1       # PowerShell dump analysis helper
```

## Usage

The skill activates automatically when you:

- Write Windows kernel driver code
- Ask about IOCTL handling or pool management
- Debug a BSOD crash dump
- Review kernel-level process/memory protection

## Prerequisites

- Windows Driver Kit (WDK)
- WinDBG Preview
- Visual Studio 2022+
- Test signing enabled: `bcdedit /set testsigning on`

## Related

- [obra/superpowers](https://github.com/obra/superpowers) — Agentic skills framework

## License

MIT
