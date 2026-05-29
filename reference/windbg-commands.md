# WinDBG Kernel Debugging Command Reference

## First Responder Commands

Run these in order when analyzing a crash dump:

```
!analyze -v          # Full analysis, start here
.sympath srv*        # Set symbol path
.reload              # Reload modules with symbols
 vert             # Show OS version
```

## Module Analysis

```
lm                   # List all loaded modules
lm lm vm <name>      # Module details, version, timestamps
lm D *               # Show only drivers (all)
!drvobj <driver>     # Driver object details
!devstack <devobj>   # Device stack
!devnode 0 1         # Device tree
```

## Memory Analysis

```
!pool <address>              # Pool info for address
!poolused 2                  # Pool usage summary (sorted by tag)
!poolfind <tag>              # Find all allocations by pool tag
!address <address>           # Virtual address info
!pte <address>               # Page table entry
!physical <PFN>              # Physical page info
dq <address> L<count>        # Dump quadwords
db <address> L<count>        # Dump bytes
dt <type> <address>          # Dump typed structure
```

## Process and Thread

```
!process 0 0                 # List all processes
!process 0 7 <pid/name>      # Process details with threads
!thread <address>            # Thread details
!ready                       # Ready threads
!running                     # Currently running thread
.process <EPROCESS>          # Switch process context
```

## Stack and Exception

```
kb                           # Stack with params
kpn                          # Stack with frame numbers
kf                           # Stack with stack usage
.frame N                     # Switch to frame
.ezr -1                      # Exception record
.cxr                         # Context record (after .exr)
!chking                      # Check for corrupted stack
```

## IRP and IOCTL

```
!irp <address>               # IRP details
!ioctl <address>             # IOCTL decode
!irpfind                     # Find IRPs in system
!pci                        # PCI device config
```

## Object Manager

```
!object <address>            # Object details
!handle 0 <pid>              # Handle table for process
!obtrace <address>           # Object reference tracing
```

## Synchronization

```
!lock <address>              # Lock details
!deadlock                    # Deadlock detection
!dumpsync                   # Sync object summary
!critsec <address>           # Critical section
```

## Pool Debugging

```
!pool                          # Pool header info
!poolused 2                    # Pool usage by tag
!poolfind <tag>                # Find tag allocations
!poolval <address>             # Validate pool header
!pfn <PFN>                     # Page frame number info
```

## Network (for network driver debugging)

```
!ndiskd.netadapter <name>      # Net adapter info
!ndiskd.minidriver <name>      # Minidriver details
!nbl <address>                 # NET_BUFFER_LIST
```

## Useful Kernel Structures

```
dt nt!_EPROCESS
dt nt!_ETHREAD
dt nt!_KPROCESS
dt nt!_IRP
dt nt!_IO_STACK_LOCATION
dt nt!_DRIVER_OBJECT
dt nt!_DEVICE_OBJECT
dt nt!_PEB
dt nt!_TEB
```

## Conditional Breakpoints

```
bp driver!Function "r $t0 = @rcx; .if (@$t0 > 0x1000) {} .else {gc}"
bp driver!Function ".printf \"Called\\n\"; gc"
bu driver!Function "!pool @rdx; gc"
```

## Scripting

```
$$ Run a command script:
$$>a< C:\scripts\analyze.txt

$$ Python scripting (WinDBG Preview):
!py
import pydbg
pydbg.dprintf("Hello from Python")
```
