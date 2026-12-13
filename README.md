# Velamen

Packs the whole deployment directory of a Windows application into one EXE. Files and DLLs are read and loaded straight from the EXE, without extracting anything to disk and without changing the application's code.

```toml
# velamen.toml
entry = "publish/AvaloniaApp.exe"
files = ["."]  # everything in the entry's directory
```

```text
velamen pack velamen.toml --out dist/AvaloniaApp.exe
velamen inspect dist/AvaloniaApp.exe [--json]
velamen verify dist/AvaloniaApp.exe [--json]
```

The same velamen and inputs give the same product. Creation and last write times are recorded in the package; `--source-date-epoch <SECONDS>` (or `SOURCE_DATE_EPOCH`) records later times as that time, so the product does not depend on when the inputs were checked out.

| Exit code | From | Meaning |
| --- | --- | --- |
| 0 | CLI | Success |
| 1 | CLI | The input or the product failed a check |
| 2 | CLI | Usage or I/O error |
| 220 | Product | The package is damaged or the runtime cannot start; the application does not run |
| 221 | Product | A packaged DLL failed to load; the application does not run |

## Supported programs

| Program | x64 | ARM64 |
| --- | --- | --- |
| Native | Supported | Planned |
| .NET: single-file, multi-file, AOT | Supported | Planned |
| .NET: C++/CLI mixed mode | Supported | Planned |

Not supported: 32-bit programs, .NET Framework, programs that depend on private side-by-side (SxS) assemblies.

## Manifest

- `entry` is relative to the manifest and `files` to the entry's directory; a relative path is also the path inside the package.
- `files` lists files or directories, with `"."` for the entry's whole directory. Wildcards are not supported.
- Native DLLs and managed assemblies in the package are loaded from the package. Native DLLs for other architectures (such as other platforms under `runtimes` in a portable publish) are packed as plain files.

## Differences from a deployment on disk

Packaged files appear in the product's directory, merged with what is on disk; a packaged file wins over a file on disk with the same name, and packaged files are read-only. Paths reached through `subst`, symbolic links or junctions do not see them.

| Case | Result |
| --- | --- |
| `FILE_FLAG_OVERLAPPED` for packaged files | `ERROR_NOT_SUPPORTED` |
| 8.3 short names of packaged files and directories | None |
| `LoadLibraryEx` flags other than search paths and data or resource loads | `ERROR_NOT_SUPPORTED` |
| Loading a packaged DLL of another architecture as an image | `ERROR_MOD_NOT_FOUND` (`ERROR_BAD_EXE_FORMAT` on disk) |
| Renaming or moving a packaged file or directory, replacing a packaged file, or removing an empty packaged directory | `ERROR_ACCESS_DENIED` |
| Extended parameters of `CreateFileMapping2` and `MapViewOfFile3` for packaged files | `ERROR_NOT_SUPPORTED` |
| A static import in the entry's import chain, also through export forwarders, of a DLL that is neither packaged nor part of Windows, or of an export a packaged DLL lacks | `velamen pack` rejects it (on disk the application fails to start with 0xC0000135 or 0xC0000139) |
| A packaged DLL the application needs at startup fails to load or initialize, or an entry's import of one cannot be bound (such as a forwarder to an export a Windows DLL lacks) | Exit code 221, reporting the Windows error, such as 127, 87 or 1114, and the import that does not bind when the DLLs' images show it (on disk the process ends with the matching status, such as 0xC0000139, 0xC000000D or 0xC0000142) |

- File mappings and sections of packaged files must be unnamed, read-only data sections (no `SEC_IMAGE`, copy-on-write or executable views).
- Handles of files and directories that exist only in the package stay in the process: opening or duplicating one within the process ignores the inheritance flag, and duplicating it into another process or setting `HANDLE_FLAG_INHERIT` fails with `ERROR_NOT_SUPPORTED`. A packaged file therefore cannot be passed as a child's standard input; pipe its contents to the child instead.
- A directory that exists both in the package and on disk has a real handle: another process that inherits or receives it sees only the directory on disk.
- A packaged EXE cannot be started as a child process.
- The packaged DLLs the entry imports, and the DLLs first loaded with them, initialize after the Windows DLLs the entry imports and get a null `lpReserved` in `DllMain` for `DLL_PROCESS_ATTACH`, as for a dynamic load. While they initialize, the process's module list holds `velamen-imports-<random>.dll`, a DLL without code.

## Known limitations

- The runtime DLL and each module the runtime loads are mapped from a placeholder PE without contents, `<short path of %TEMP%>\velamen-<pid>-<nonce>\velamen-runtime.dll` or `<short path of %TEMP%>\velamen-<pid>-<nonce>\<n>\<file name>`, which is the module's path wherever the runtime does not answer, such as in Toolhelp snapshots and dumps.
- A file put in place of a placeholder or beside it, or a link in place of its directory, before Windows loads it can make the start fail with exit code 220 or 221, or a later load of a packaged DLL fail with `ERROR_BAD_EXE_FORMAT`; no code of that file or behind that link runs. Against a link, this relies on Windows reporting every module of a load before it initializes any, which Microsoft does not document (measured on Windows 11 build 26300), and a GUI program may end without an error box.
- Under a temporary directory whose short path is long, a packaged DLL with a manifest fails to load where its placeholder's path is longer than 250 UTF-16 code units, and a Toolhelp module snapshot fails with `ERROR_MORE_DATA` once a placeholder's path reaches 256.
- On a volume without short names, a packaged DLL that the entry or another packaged DLL imports fails to load where the temporary directory's path holds a `;`, which a DLL search path cannot list.
- A directory only the package has becomes one on disk when something is first created in it, it is opened for asynchronous I/O (as directory watchers open it) or made the current directory, or a DOS device name in it such as `dir\NUL` is opened.
- The runtime does not see `LOAD_LIBRARY_SAFE_CURRENT_DIRS` in default DLL directories set before it starts, as a statically imported DLL's `DllMain` can set them: a load by name then may still find a packaged DLL in the current directory.
- Where the runtime cannot tell which default DLL directories were set before it started, a load by name without search flags searches only the directories Windows lists for it: not a user directory only the package has, and for a module, not `.`.
- `velamen pack` rejects a static import or export forwarder in the entry's import chain that names a DLL with a non-ASCII name. Windows decodes such a name with the process's ANSI code page, which the machine and the application manifest's `activeCodePage` decide, so which packaged DLL it names is not known when packing.
- While a packaged DLL initializes (`DllMain`, TLS callbacks), CFG does not block invalid indirect calls; once loading completes, it behaves as for a module loaded from disk.
- A packaged DLL's pages have the protections of a module loaded from disk, except as `VirtualQuery` reports them: pages Windows only reserves past the end of a section are committed with `PAGE_NOACCESS`, and pages of writable sections are already private copies (`PAGE_READWRITE` or `PAGE_EXECUTE_READWRITE` instead of `PAGE_WRITECOPY` or `PAGE_EXECUTE_WRITECOPY`). The same applies to the copy-on-write page of the entry EXE's first TLS callback slot where the runtime starts from it.
