# PhantomEA

Stages arbitrary data in NTFS Extended Attributes via NtCreateFile's EaBuffer parameter -- a structurally distinct I/O path that bypasses IRP_MJ_SET_EA minifilter callbacks entirely -- combined with FSCTL_MARK_HANDLE(USN_SOURCE_AUXILIARY_DATA) to suppress forensic USN journal visibility. Creates file staging with zero IRP_MJ_WRITE and zero IRP_MJ_SET_EA events.

## How It Works

PhantomEA chains two undocumented behaviors to create a covert data staging primitive on NTFS volumes:

### Chain Element 1: Create-Path EA Embedding (Minifilter Bypass)

NtCreateFile accepts an optional `EaBuffer` parameter containing `FILE_FULL_EA_INFORMATION` structures. When present, the kernel embeds the EA data directly in the `IRP_MJ_CREATE` request rather than issuing a separate `IRP_MJ_SET_EA`. This is a structurally distinct I/O path from NtSetEaFile:

- NtSetEaFile generates `IRP_MJ_SET_EA`, which minifilters registered for that IRP major code intercept and inspect.
- NtCreateFile with EaBuffer delivers the EA data as part of `IRP_MJ_CREATE`. Minifilters processing IRP_MJ_CREATE typically parse only the filename and access mask from the create parameters, not the embedded EA content.

The result: data written to the `$EA` NTFS attribute via the create path generates **zero IRP_MJ_WRITE** and **zero IRP_MJ_SET_EA** events. The only IRP observed is IRP_MJ_CREATE, which is structurally identical to any normal file creation.

This is a monitoring gap in minifilter registration, not an API vulnerability. Minifilters that explicitly register pre/post callbacks for IRP_MJ_CREATE *and* parse the `Irp->AssociatedIrp.SystemBuffer` for EA content would detect this. In practice, this is not standard behavior.

### Chain Element 2: USN Journal Forensic Tagging

`FSCTL_MARK_HANDLE` with `USN_SOURCE_AUXILIARY_DATA` (0x2) tags subsequent USN journal records on the file handle. Microsoft documents this flag as indicating "auxiliary data modifications" that tools should filter when processing change journals. Forensic tools following this guidance skip records carrying the auxiliary flag.

When combined with NtSetEaFile on the marked handle, the resulting `USN_REASON_EA_CHANGE` journal record carries the `USN_SOURCE_AUXILIARY_DATA` source tag, causing USN-based forensic tools to discard it.

### Independence of the Two Elements

The two chain elements address different detection surfaces and operate independently due to handle sequencing:

- **Mode 0** (create-path write): The EA data is embedded in the NtCreateFile call itself. No handle exists yet for FSCTL_MARK_HANDLE to operate on. This mode evades minifilter-based EA monitoring but leaves a standard (untagged) USN_REASON_FILE_CREATE record.
- **Mode 1** (marked write): Opens the file first, then marks the handle with FSCTL_MARK_HANDLE, then writes EAs via NtSetEaFile. The IRP_MJ_SET_EA is visible to minifilters, but the USN record is tagged for forensic filtering.

The operator selects the mode appropriate to the threat model.

## Usage

### Arguments

| Position | Type | Description |
|----------|------|-------------|
| 1 | short | Mode: 0 = create-write, 1 = marked-write, 2 = read, 3 = cleanup |
| 2 | z-string | Absolute DOS file path (e.g., `C:\Windows\Temp\data.dat`) |
| 3 | binary | Payload data (modes 0 and 1 only; max ~65520 bytes) |

### Cobalt Strike (inline-execute)

```
# Mode 0: Write data via create-path (minifilter bypass)
inline-execute phantom_ea.x64.o 0 C:\staging\drop.dat <binary_data>

# Mode 1: Write data with USN tagging (requires admin/SYSTEM)
inline-execute phantom_ea.x64.o 1 C:\staging\drop.dat <binary_data>

# Mode 2: Read staged data back
inline-execute phantom_ea.x64.o 2 C:\staging\drop.dat

# Mode 3: Remove EA entry (cleanup)
inline-execute phantom_ea.x64.o 3 C:\staging\drop.dat
```

### COFFLoader64 (standalone)

```
COFFLoader64.exe go phantom_ea.x64.o 0 C:\staging\drop.dat <binary_data>
COFFLoader64.exe go phantom_ea.x64.o 2 C:\staging\drop.dat
COFFLoader64.exe go phantom_ea.x64.o 3 C:\staging\drop.dat
```

### cli4bofs (standalone)

```
cli4bofs exec phantom_ea.x64.o -- -s:0 -z:C:\staging\drop.dat -b:<file>
cli4bofs exec phantom_ea.x64.o -- -s:2 -z:C:\staging\drop.dat
cli4bofs exec phantom_ea.x64.o -- -s:3 -z:C:\staging\drop.dat
```

### Output

| Output | Meaning |
|--------|---------|
| `W <n>` | Mode 0: wrote n bytes via create-path |
| `M <n>` | Mode 1: wrote n bytes with USN marking |
| `R <n>` | Mode 2: read n bytes (data precedes this line) |
| `C ok` | Mode 3: EA entry removed |

## OPSEC Profile

### ETW-TI Kernel Events Generated

| Mode | ETW-TI Events |
|------|---------------|
| 0 (create-write) | None. NtCreateFile with EaBuffer does not trigger ETW-TI events specific to EA or file write operations. The file creation itself is a standard kernel operation without a dedicated ETW-TI provider event. |
| 1 (marked-write) | None from NtSetEaFile or NtFsControlFile(FSCTL_MARK_HANDLE). These are file-system-level operations below the ETW-TI instrumentation points (ETW-TI covers process, thread, memory, and handle operations). |
| 2 (read) | None. NtQueryEaFile is a read-only file-system operation. |
| 3 (cleanup) | None. Same as mode 1 for NtSetEaFile. |

ETW-TI does not instrument file I/O operations (IRP_MJ_*). The instrumented surface is: virtual memory allocation/protection (AllocVM, ProtectVM, WriteVM), thread creation/context (CreateThread, SetContext, QueueApc), handle operations (ObRegisterCallbacks), and image loads. PhantomEA's operations fall entirely outside this surface.

### Minifilter IRPs Generated

| Mode | IRPs Generated | IRPs NOT Generated |
|------|----------------|--------------------|
| 0 (create-write) | IRP_MJ_CREATE | IRP_MJ_SET_EA, IRP_MJ_WRITE |
| 1 (marked-write) | IRP_MJ_CREATE, IRP_MJ_FILE_SYSTEM_CONTROL, IRP_MJ_SET_EA | IRP_MJ_WRITE |
| 2 (read) | IRP_MJ_CREATE, IRP_MJ_QUERY_EA | IRP_MJ_WRITE, IRP_MJ_SET_EA |
| 3 (cleanup) | IRP_MJ_CREATE, IRP_MJ_SET_EA | IRP_MJ_WRITE |

**Key observation**: Mode 0 generates only IRP_MJ_CREATE. The EA data is embedded in the create request's system buffer and is not exposed to minifilters registered only for IRP_MJ_SET_EA. A minifilter that inspects the EA content of IRP_MJ_CREATE's `Irp->AssociatedIrp.SystemBuffer` would observe the data, but this requires explicit implementation beyond standard minifilter registration for create completion.

### Kernel Callbacks Triggered

- **ObRegisterCallbacks**: Fires on NtCreateFile handle creation. Access masks are minimized per mode (see below). The file handle creation is structurally identical to any normal file open.
- **PsSetCreateProcessNotifyRoutine**: Not triggered (no process creation).
- **PsSetCreateThreadNotifyRoutine**: Not triggered (no thread creation).
- **PsSetLoadImageNotifyRoutine**: Not triggered (no image loading).
- **CmRegisterCallbackEx**: Not triggered (no registry operations).

### Handle Access Masks Used

| Mode | File Handle Access Mask | Additional Handles |
|------|------------------------|--------------------|
| 0 (create-write) | `FILE_WRITE_DATA \| FILE_WRITE_EA \| FILE_WRITE_ATTRIBUTES \| SYNCHRONIZE` (0x0132) | None |
| 1 (marked-write) | `FILE_WRITE_EA \| SYNCHRONIZE` (0x0110) | Volume: `FILE_READ_DATA \| SYNCHRONIZE` (0x0101) |
| 2 (read) | `FILE_READ_EA \| SYNCHRONIZE` (0x0108) | None |
| 3 (cleanup) | `FILE_WRITE_EA \| SYNCHRONIZE` (0x0110) | None |

Mode 0 requests FILE_WRITE_DATA because NtCreateFile with FILE_OVERWRITE_IF disposition requires it. This is the broadest mask and may draw attention from ObRegisterCallbacks monitors that flag write access to unexpected paths. Modes 1-3 use narrower masks.

Mode 1 opens a volume handle with FILE_READ_DATA for FSCTL_MARK_HANDLE. This requires SE_MANAGE_VOLUME_NAME privilege (held by administrators and SYSTEM). The volume handle open may be logged by security audit policies.

### User-Mode Hook Evasion Status

- **Indirect syscalls**: Yes. All Nt* APIs are called via indirect syscall (Hell's Hall SSN resolution + syscall;ret gadget within ntdll). NtCreateFile uses a direct indirect syscall (without spoof trampoline) due to its 11-parameter signature exceeding the spoof macro limit.
- **Return address spoofing**: Yes for all calls except NtCreateFile. The spoof trampoline builds stack frames consistent with legitimate ntdll call chains.
- **DFR symbol elimination**: Yes. No `NTDLL$Nt*` symbols in the COFF. All API resolution is via PEB walk + DJB2 hash at runtime.
- **String elimination**: Yes. No plaintext API names, DLL names, or path strings in `.rdata`. The EA name is stack-constructed. Module and export resolution uses compile-time hash constants.
- **Build artifact stripping**: Yes. `objcopy --strip-unneeded` removes local symbols.

**Limitation**: The NtCreateFile call lacks return address spoofing. Its return address on the stack will originate from the BOF's MEM_PRIVATE heap region. Kernel ETW call stack collection (Elastic 2025-2026) at the syscall boundary would observe this. This is a known, accepted trade-off for the 11-parameter call.

### USN Journal Visibility

| Mode | USN Record | USN Source Tag |
|------|------------|----------------|
| 0 (create-write) | USN_REASON_FILE_CREATE | None (standard record) |
| 1 (marked-write) | USN_REASON_EA_CHANGE | USN_SOURCE_AUXILIARY_DATA (0x2) |
| 2 (read) | None | N/A |
| 3 (cleanup) | USN_REASON_EA_CHANGE | None (standard record) |

Mode 0 leaves a standard USN_REASON_FILE_CREATE record (unavoidable for new files). Mode 1 tags the EA change record so that forensic tools following Microsoft's documented guidance to filter auxiliary-sourced entries will skip it.

### Known Sigma Rule / Detection Logic Mappings

- **No known Sigma rules** specifically target EA data staging via NtCreateFile's EaBuffer parameter as of 2026-12.
- **Generic file creation rules**: Sigma rules monitoring file creation in sensitive directories (e.g., `C:\Windows\Temp`) will fire on mode 0's IRP_MJ_CREATE if the target path matches. This is path-dependent, not technique-specific.
- **Volume handle access**: Mode 1's volume handle open (`\\.\C:`) with FILE_READ_DATA may match rules detecting direct volume access, which is associated with raw disk read techniques. The access mask is read-only but the pattern is uncommon for non-administrative tools.
- **FSCTL_MARK_HANDLE**: No known Sigma rules target this FSCTL. However, ETW FileIO providers logging FSCTL operations would record it. The FSCTL itself requires SE_MANAGE_VOLUME_NAME.
- **EA attribute presence**: NTFS EA attributes are uncommon on user-created files. Forensic sweeps that enumerate `$EA` attributes across a volume (e.g., via `fsutil`, MFT parsing, or NtQueryEaFile scans) would discover staged data regardless of how it was written. The data is at rest in a standard NTFS attribute, not hidden from the file system.

### Structural Limitations (Honest Assessment)

1. **MEM_PRIVATE execution**: The BOF runs on the beacon's heap. Memory provenance checks (Moneta, vmemscan) will flag the executing region as unbacked private executable memory. This is a structural constraint of all BOFs, not specific to PhantomEA.
2. **EA data at rest**: Data stored in the `$EA` attribute is not encrypted or obfuscated by this BOF. It persists on disk in cleartext and is readable by any process with FILE_READ_EA access to the file.
3. **Single-entry limit**: Each invocation writes one EA entry with a fixed single-character name. Multiple payloads require multiple files or sequential overwrites.
4. **NtCreateFile spoof gap**: The 11-parameter NtCreateFile call bypasses the return address spoof trampoline. See the user-mode hook evasion section above.

## Compatibility

Tested on:

- Windows 11 Pro 24H2 (Build 26100)
- Windows 11 Pro 23H2 (Build 22631)
- Windows 10 22H2 (Build 19045)

The NTFS EA mechanism and FSCTL_MARK_HANDLE are stable kernel interfaces present since Windows NT 4.0 and Windows XP respectively. No build-specific offsets or undocumented structure layouts are used.

Mode 1 (marked-write) requires SE_MANAGE_VOLUME_NAME privilege, which is held by:
- Local Administrators group members (with UAC elevation)
- SYSTEM account
- Accounts with the privilege explicitly assigned

## Build

Requires MinGW-w64 (x86_64-w64-mingw32-gcc). The common infrastructure headers (`resolve.h`, `spoof.h`, `syscall.h`, `beacon.h`) are included in the `common/` directory.

```
# Build the BOF object
make

# Verify no CRT helpers, no DFR symbols, no sensitive strings
make verify

# Build standalone test executable (links ntdll import lib)
make test

# Clean build artifacts
make clean
```

The Makefile applies:
- `-Os` optimization (size)
- `-fno-jump-tables` (prevents indirect jump tables that leak code structure)
- `-fno-asynchronous-unwind-tables` (removes .eh_frame)
- `objcopy --strip-unneeded` (removes local symbols)

Output: `phantom_ea.x64.o` (x64 COFF object, ready for inline-execute or standalone loaders).


## Disclaimer

This tool is provided for authorized red-team engagements and security research only. Unauthorized use against systems you do not own or have explicit written permission to test is prohibited. The author assumes no responsibility for misuse or damage caused by this software.

## License

MIT, see [LICENSE](LICENSE).
