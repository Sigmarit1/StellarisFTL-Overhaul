; Export stubs for the version.dll proxy (x64, MASM).
;
; Each stub jumps to the real System32 function. If the real address is not
; resolved yet, the stub saves the argument registers, calls
; ResolveVersionExports (C++), restores them and jumps. No signatures are needed:
; the original arguments and return address are passed through untouched.

EXTERN ResolveVersionExports:PROC

PROXY_STUB MACRO name
    EXTERN real_&name:QWORD
    PUBLIC proxy_&name
proxy_&name PROC
    mov     rax, qword ptr [real_&name]
    test    rax, rax
    jz      @F
    jmp     rax
@@:
    ; entry: rsp = 8 mod 16. 4 pushes keep it 8 mod 16; sub 28h makes it 0 mod 16
    ; and leaves 32 bytes of shadow space for the call.
    push    rcx
    push    rdx
    push    r8
    push    r9
    sub     rsp, 28h
    call    ResolveVersionExports
    add     rsp, 28h
    pop     r9
    pop     r8
    pop     rdx
    pop     rcx
    jmp     qword ptr [real_&name]
proxy_&name ENDP
ENDM

.code
PROXY_STUB GetFileVersionInfoA
PROXY_STUB GetFileVersionInfoByHandle
PROXY_STUB GetFileVersionInfoExA
PROXY_STUB GetFileVersionInfoExW
PROXY_STUB GetFileVersionInfoSizeA
PROXY_STUB GetFileVersionInfoSizeExA
PROXY_STUB GetFileVersionInfoSizeExW
PROXY_STUB GetFileVersionInfoSizeW
PROXY_STUB GetFileVersionInfoW
PROXY_STUB VerFindFileA
PROXY_STUB VerFindFileW
PROXY_STUB VerInstallFileA
PROXY_STUB VerInstallFileW
PROXY_STUB VerLanguageNameA
PROXY_STUB VerLanguageNameW
PROXY_STUB VerQueryValueA
PROXY_STUB VerQueryValueW
END
