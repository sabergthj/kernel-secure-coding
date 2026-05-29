---
name: kernel-secure-coding
description: Use when writing Windows kernel drivers, reviewing driver security, analyzing BSOD crash dumps, or implementing kernel-level process/memory protection. Use when the user mentions IRQL, pool tags, driver signing, ObRegisterCallbacks, or kernel exploit mitigation.
---

# Kernel Secure Coding

## Overview

Windows kernel drivers operate at the highest privilege level (Ring 0). A single bug (null pointer dereference, pool overflow, use-after-free) causes BSOD or creates a security vulnerability. This skill provides systematic patterns for writing secure kernel drivers and analyzing crash dumps.

**Core principle:** Kernel code must be defensive by default. Every allocation, every pointer dereference, every IRP dispatch is a potential crash or exploit.

## The Iron Law

```
NO KERNEL CODE WITHOUT PROPER ERROR HANDLING
```

If you didn't check the return value of `ExAllocatePoolWithTag`, you introduced a bug. If you didn't validate `IOCTL` input buffer lengths, you introduced a vulnerability.

## When to Use

- Writing a Windows kernel driver (WDM, WDF, minifilter)
- Reviewing driver code for security issues
- Debugging a BSOD crash dump with WinDBG
- Implementing process/memory protection at kernel level
- Analyzing kernel exploit PoCs
- Working with IOCTLs, IRPs, or driver dispatch routines

Do NOT use for:
- User-mode application debugging
- Hardware driver development (those need HW-specific domain knowledge)
- Filesystem minifilter design patterns (separate skill)

## The Four-Phase Secure Kernel Development Cycle

### Phase 1: Crash Dump Analysis

When investigating a kernel bug or BSOD:

1. **Load the crash dump:**
   ```
   WinDBG: .dumpdebug /m C:\path\to\MEMORY.DMP
          !analyze -v
   ```

2. **Identify the faulting code:**
   - `!analyze -v` shows bugcheck code, faulting module, and stack trace
   - `lm` lists loaded modules
   - `.exr -1` shows exception record
   - `.cxr` shows context record (registers at crash time)

3. **Common bugcheck codes:**
   - `0xD1 (DRIVER_IRQL_NOT_LESS_OR_EQUAL)` - bad pointer access at wrong IRQL
   - `0x50 (PAGE_FAULT_IN_NONPAGED_AREA)` - accessing freed or paged memory at high IRQL
   - `0xBE (ATTEMPTED_WRITE_TO_READONLY_MEMORY)` - writing to code section
   - `0x7E (SYSTEM_THREAD_EXCEPTION_NOT_HANDLED)` - unhandled exception in driver

4. **Examine the faulting driver:**
   ```
   lm lm vm <driver_name>
   !drvobj <driver_object>
   !devstack <device_object>
   ```

5. **Trace the call stack:**
   ```
   kb        # Show stack with parameters
   kpn       # Frame numbers and parameters
   .frame N  # Switch to frame N, then dv to see locals
   ```

6. **Examine memory:**
   ```
   !pool <address>            # Identify pool allocation
   !address <address>         # Virtual address info
   dt <type> <address>        # Dump typed structure at address
   dq <address> L<count>      # Dump quadwords
   ```

### Phase 2: Secure IOCTL Implementation

IOCTL handlers are the most common source of kernel vulnerabilities.

#### Input Validation Checklist

```c
// BAD: No input validation
case IOCTL_MY_CODE:
    PULONG input = (PULONG)Irp->AssociatedIrp.SystemBuffer;
    CopyMemory(output, input, *input);  // Whoops! *input could be anything
    break;

// GOOD: Full validation
case IOCTL_MY_CODE:
{
    PIO_STACK_LOCATION stack = IoGetCurrentIrpStackLocation(Irp);
    ULONG inLen = stack->Parameters.DeviceIoControl.InputBufferLength;
    ULONG outLen = stack->Parameters.DeviceIoControl.OutputBufferLength;

    if (inLen < sizeof(MY_INPUT) || outLen < sizeof(MY_OUTPUT)) {
        status = STATUS_BUFFER_TOO_SMALL;
        break;
    }

    PMY_INPUT input = (PMY_INPUT)Irp->AssociatedIrp.SystemBuffer;
    PMY_OUTPUT output = (PMY_OUTPUT)Irp->AssociatedIrp.SystemBuffer;

    // Validate embedded pointers (method neither only clears METHOD_NEITHER)
    // Validate any size/length fields in the input structure
    if (input->Size > MAX_ALLOWED_SIZE) {
        status = STATUS_INVALID_PARAMETER;
        break;
    }

    // Safe copy with bounds checking
    RtlZeroMemory(output, sizeof(MY_OUTPUT));
    RtlCopyMemory(&output->Data, &input->Data, min(input->Size, MAX_ALLOWED_SIZE));
    status = STATUS_SUCCESS;
    break;
}
```

#### METHOD_NEITHER Validation

METHOD_NEITHER IOCTLs require EXTRA care because the input/output buffers are user-mode addresses:

```c
// REQUIRED: Probe and lock before using METHOD_NEITHER buffers
case IOCTL_USER_ADDRESS:
{
    PMY_INPUT input = (PMY_INPUT)stack->Parameters.DeviceIoControl.Type3InputBuffer;
    PMY_OUTPUT output = (PMY_OUTPUT)Irp->UserBuffer;

    __try {
        ProbeForWrite(output, sizeof(MY_OUTPUT), 1);
        ProbeForRead(input, sizeof(MY_INPUT), 1);

        // Safe to use after probing
        RtlCopyMemory(output, input, sizeof(MY_INPUT));
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        status = GetExceptionCode();
    }
    break;
}
```

### Phase 3: Safe Memory and Pool Management

#### Pool Allocation Rules

```c
// BAD: Untagged, unchecked allocation
PVOID buffer = ExAllocatePoolWithTag(NonPagedPool, size, ' MyT');
// What if size is 0? What if allocation fails?

// GOOD: Every allocation must check
PVOID buffer = ExAllocatePoolWithTag(NonPagedPool, size, POOL_TAG);
if (!buffer) {
    DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL,
        "Allocation failed: %lu bytes, tag %c%c%c%c\n",
        size, (POOL_TAG >> 0) & 0xFF, (POOL_TAG >> 8) & 0xFF,
        (POOL_TAG >> 16) & 0xFF, (POOL_TAG >> 24) & 0xFF);
    return STATUS_INSUFFICIENT_RESOURCES;
}
RtlZeroMemory(buffer, size);  // Always zero-initialize
```

**Pool tag rules:**
- Use 4-character pool tags (e.g., `'KpGd'`)
- Tags are stored reversed in memory (little-endian)
- Use `!poolfind <tag>` in WinDBG to find all allocations from your driver

#### Use-After-Free Prevention

```c
// BAD: No synchronization, no NULL after free
ExFreePoolWithTag(g_SharedBuffer, POOL_TAG);
// g_SharedBuffer still points to freed memory!
g_SharedBuffer = NULL;  // MUST NULL after free

// GOOD: Synchronized access with proper cleanup
ExAcquireResourceExclusive(&g_Lock, TRUE);
if (g_SharedBuffer) {
    ExFreePoolWithTag(g_SharedBuffer, POOL_TAG);
    g_SharedBuffer = NULL;
}
ExReleaseResource(&g_Lock);
```

### Phase 4: Process and Object Protection

#### Using ObRegisterCallbacks

```c
// Register callback to block dangerous handle operations
OB_CALLBACK_REGISTRATION cbReg = {
    OB_FLT_REGISTRATION_VERSION,
    1,                           // One registration entry
    RTL_CONSTANT_OBJECT_ATTRIBUTES,
    L"DriverName",
    &opReg,                      // OB_OPERATION_REGISTRATION
    1
};

OB_PREOP_CALLBACK_STATUS PreCallback(
    PVOID Context,
    POB_PRE_OPERATION_INFORMATION Info)
{
    if (Info->KernelHandle) return OB_PREOP_SUCCESS;

    // Remove dangerous access rights
    if (Info->Operation == OB_OPERATION_HANDLE_CREATE) {
        Info->Parameters->CreateHandleInformation.DesiredAccess
            &= ~PROCESS_TERMINATE;
    }
    return OB_PREOP_SUCCESS;
}
```

#### Process Protection Pattern

```c
// Store protected PIDs with proper synchronization
NTSTATUS AddProtectedProcess(ULONG Pid) {
    ExAcquireResourceExclusive(&g_Lock, TRUE);
    if (g_PidCount >= MAX_PIDS) {
        ExReleaseResource(&g_Lock);
        return STATUS_BUFFER_TOO_SMALL;
    }
    g_ProtectedPids[g_PidCount++] = Pid;
    ExReleaseResource(&g_Lock);
    return STATUS_SUCCESS;
}

// Check in callback
BOOLEAN IsProtected(PEPROCESS Process) {
    ULONG pid = (ULONG)(ULONG_PTR)PsGetProcessId(Process);
    BOOLEAN found = FALSE;
    ExAcquireResourceShared(&g_Lock, TRUE);
    for (ULONG i = 0; i < g_PidCount; i++) {
        if (g_ProtectedPids[i] == pid) { found = TRUE; break; }
    }
    ExReleaseResource(&g_Lock);
    return found;
}
```

## WinDBG Quick Reference for Crash Analysis

| Command | Purpose |
|---------|---------|
| `!analyze -v` | Full crash analysis (start here) |
| `kb / kpn` | Stack trace |
| `.exr -1` | Exception record |
| `.cxr` | Context record |
| `lm lm vm <module>` | Module info with version |
| `!drvobj <obj>` | Driver object details |
| `!devstack <devobj>` | Device stack |
| `!pool <addr>` | Pool allocation info |
| `dt <type> <addr>` | Dump typed structure |
| `!process 0 7 <proc>` | Process details |
| `!thread <addr>` | Thread details |
| `!irp <addr>` | IRP details |
| `!ioctl <addr>` | IOCTL decode |
| `!obtrace` | Object reference tracing |

## Common Mistakes

| Mistake | Consequence | Fix |
|---------|-------------|-----|
| Not checking ExAllocatePoolWithTag return | BSOD on allocation failure | Check `!buffer` before use |
| Using NonPagedPool at PASSIVE_LEVEL only | BSOD if IRQL > DISPATCH_LEVEL | Use NonPagedPoolNx for modern Windows |
| Missing SEH around user-mode buffer access | BSOD from invalid user address | `__try/__except` around probe/copy |
| Race condition on shared state | BSOD or logic bug | Use `ExAcquireResourceXxx` or `ExInterlockedXxx` |
| No input length validation in IOCTL | Memory corruption / exploit | Check `InputBufferLength` first |
| Not NULLing pointers after free | Use-after-free | Always set `ptr = NULL` after free |
| Wrong pool type (paged at IRQL ≥ DISPATCH) | Page fault BSOD | Use NonPagedPool or NonPagedPoolNx |
| Missing `ProbeForWrite` before METHOD_NEITHER | Kernel memory leak/exploit | Always probe before use |

## Red Flags - STOP and Review

If you see any of these in kernel code:

- Untagged pool allocation (`ExAllocatePoolWithTag` without tag)
- IOCTL handler without `InputBufferLength` check
- `METHOD_NEITHER` without `ProbeForRead`/`ProbeForWrite`
- Global/static buffer without synchronization
- Pointer used after `ExFreePoolWithTag`
- Hardcoded buffer sizes without overflow check
- `KeLowerIrql` without knowing current IRQL
- User address dereferenced without `__try/__except`
- Any `RtlCopyMemory` with user-controlled size

**ALL of these mean: STOP. Fix the issue before proceeding.**

## Testing Checklist

Before deploying a kernel driver:

- [ ] Driver loads without error (`sc start <driver>`)
- [ ] Driver unloads cleanly (`sc stop <driver>`)
- [ ] All IOCTLs tested with malformed input (zero length, max length, invalid codes)
- [ ] Stress test: 1000+ concurrent IOCTL calls from multiple threads
- [ ] Pool tag visible in `!poolfind`
- [ ] No leaks on unload (PoolMon or driver verifier)
- [ ] Driver Verifier enabled during testing: `verifier.exe /flags 0x9FBB /driver <driver.sys>`
- [ ] Test on both clean system and under load
- [ ] Process callback fires and blocks correctly

## Related

- `superpowers:systematic-debugging` - For general bug investigation before kernel debugging
- `superpowers:test-driven-development` - For writing tests before driver implementation
