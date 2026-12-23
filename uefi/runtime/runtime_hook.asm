; Copyright VOLQUBIT Inc.
; For educational use only. Do not misuse.
; VOLQUBIT Inc. assumes no responsibility for any damages arising from the use of this code.


PUBLIC RuntimeHookBlobStart
PUBLIC RuntimeHookBlobEnd
PUBLIC RuntimeHookGetVariableTarget
PUBLIC RuntimeHookGetVariableStateTarget
PUBLIC RuntimeHookSetVariable
PUBLIC RuntimeHookSetVariableTarget
PUBLIC RuntimeHookSetVariableStateTarget
PUBLIC RuntimeVirtualNotify

RT_STATE_ORIGINAL_GET_VARIABLE EQU 0
RT_STATE_CONVERT_POINTER       EQU 8
RT_STATE_GET_TARGET_SLOT       EQU 10h
RT_STATE_ORIGINAL_SET_VARIABLE EQU 18h
RT_STATE_SET_TARGET_SLOT       EQU 20h
RT_STATE_SELF                  EQU 28h
RT_STATE_PENDING_IO            EQU 30h
RT_STATE_IO_OPERATION          EQU 34h
RT_STATE_IO_SIZE               EQU 38h
RT_STATE_IO_ADDRESS            EQU 40h
RT_STATE_GET_STATE_SLOT        EQU 48h
RT_STATE_SET_STATE_SLOT        EQU 50h
RT_STATE_IO_PID                EQU 58h
RT_STATE_IO_COPIED             EQU 5Ch
RT_STATE_IO_PS_LOOKUP          EQU 60h
RT_STATE_IO_MM_COPY            EQU 68h
RT_STATE_IO_OB_DEREF           EQU 70h
RT_STATE_IO_GET_CURRENT        EQU 78h
RT_STATE_IO_DATA               EQU 80h

RT_IO_REQUEST_SIZE             EQU 1088
RT_IO_REPLY_SIZE               EQU 1064
RT_IO_MAX                      EQU 1024
RT_REPLY_DATA                  EQU 40

.CODE

ALIGN 16
RuntimeHookBlobStart:

ALIGN 16
RuntimeHookGetVariable:
    test    rcx, rcx
    jz      gv_return_invalid
    test    rdx, rdx
    jz      gv_return_invalid

    mov     rax, 4F5891D3B6E7C4A2h
    cmp     qword ptr [rdx], rax
    jne     gv_forward
    mov     rax, 630B9F1D4A5C278Eh
    cmp     qword ptr [rdx + 8], rax
    jne     gv_forward

    db      49h, 0BBh
RuntimeHookGetVariableStateTarget:
    dq      0

    cmp     dword ptr [r11 + RT_STATE_PENDING_IO], 0
    jne     gv_io_reply

    test    r9, r9
    jz      gv_return_invalid
    mov     r10, qword ptr [rsp + 28h]
    test    r10, r10
    jz      gv_ping_too_small
    cmp     qword ptr [r9], 8
    jb      gv_ping_too_small

    mov     dword ptr [r10], 54524341h
    mov     dword ptr [r10 + 4], 1
    mov     qword ptr [r9], 8
    test    r8, r8
    jz      gv_ping_success
    mov     dword ptr [r8], 6

gv_ping_success:
    xor     eax, eax
    ret

gv_ping_too_small:
    mov     qword ptr [r9], 8
    mov     rax, 8000000000000005h
    ret

gv_io_reply:
    test    r9, r9
    jz      gv_return_invalid
    mov     r10, qword ptr [rsp + 28h]
    test    r10, r10
    jz      gv_io_too_small
    cmp     qword ptr [r9], RT_IO_REPLY_SIZE
    jb      gv_io_too_small

    mov     qword ptr [r9], RT_IO_REPLY_SIZE
    test    r8, r8
    jz      gv_io_attrs_done
    mov     dword ptr [r8], 6
gv_io_attrs_done:

    mov     r8, r10
    mov     ecx, RT_IO_REPLY_SIZE
    xor     eax, eax
gv_zero_reply:
    mov     byte ptr [r8], al
    inc     r8
    dec     ecx
    jnz     gv_zero_reply

    mov     dword ptr [r10], 50524341h
    mov     dword ptr [r10 + 4], 1
    mov     eax, dword ptr [r11 + RT_STATE_IO_OPERATION]
    mov     dword ptr [r10 + 8], eax
    mov     eax, dword ptr [r11 + RT_STATE_IO_SIZE]
    mov     dword ptr [r10 + 12], eax
    mov     rax, qword ptr [r11 + RT_STATE_IO_ADDRESS]
    mov     qword ptr [r10 + 16], rax
    mov     eax, dword ptr [r11 + RT_STATE_IO_PID]
    mov     dword ptr [r10 + 32], eax

    mov     eax, dword ptr [r11 + RT_STATE_IO_OPERATION]
    cmp     eax, 1
    jb      gv_io_invalid
    cmp     eax, 4
    ja      gv_io_invalid

gv_check_size:
    mov     ecx, dword ptr [r11 + RT_STATE_IO_SIZE]
    test    ecx, ecx
    jz      gv_io_invalid
    cmp     ecx, RT_IO_MAX
    ja      gv_io_invalid

    cmp     dword ptr [r11 + RT_STATE_IO_OPERATION], 2
    ja      gv_check_process_address

    mov     rax, qword ptr [r11 + RT_STATE_IO_ADDRESS]
    mov     rdx, 0FFFF800000000000h
    cmp     rax, rdx
    jb      gv_io_invalid
    add     rax, RT_IO_MAX - 1
    jc      gv_io_invalid
    jmp     gv_do_io

gv_check_process_address:
    mov     rax, qword ptr [r11 + RT_STATE_IO_ADDRESS]
    mov     rdx, 00007FFFFFFFFC00h
    cmp     rax, rdx
    ja      gv_io_invalid
    cmp     dword ptr [r11 + RT_STATE_IO_PID], 0
    je      gv_io_invalid
    cmp     qword ptr [r11 + RT_STATE_IO_PS_LOOKUP], 0
    je      gv_io_invalid
    cmp     qword ptr [r11 + RT_STATE_IO_MM_COPY], 0
    je      gv_io_invalid
    cmp     qword ptr [r11 + RT_STATE_IO_OB_DEREF], 0
    je      gv_io_invalid
    cmp     qword ptr [r11 + RT_STATE_IO_GET_CURRENT], 0
    je      gv_io_invalid

gv_do_io:
    cmp     dword ptr [r11 + RT_STATE_IO_OPERATION], 1
    je      gv_io_read
    cmp     dword ptr [r11 + RT_STATE_IO_OPERATION], 2
    je      gv_io_write
    jmp     gv_process_copy

gv_io_read:
    mov     rdx, qword ptr [r11 + RT_STATE_IO_ADDRESS]
    lea     r8, [r10 + RT_REPLY_DATA]
    mov     ecx, dword ptr [r11 + RT_STATE_IO_SIZE]
gv_read_loop:
    mov     al, byte ptr [rdx]
    mov     byte ptr [r8], al
    inc     rdx
    inc     r8
    dec     ecx
    jnz     gv_read_loop
    jmp     gv_io_success

gv_io_write:
    mov     r8, qword ptr [r11 + RT_STATE_IO_ADDRESS]
    lea     rdx, [r11 + RT_STATE_IO_DATA]
    mov     ecx, dword ptr [r11 + RT_STATE_IO_SIZE]
gv_write_loop:
    mov     al, byte ptr [rdx]
    mov     byte ptr [r8], al
    inc     rdx
    inc     r8
    dec     ecx
    jnz     gv_write_loop
    jmp     gv_io_success

gv_process_copy:
    push    rbx
    push    rbp
    push    r12
    sub     rsp, 60h
    mov     rbx, r11
    mov     rbp, r10
    mov     qword ptr [rsp + 38h], 0
    mov     qword ptr [rsp + 40h], 0
    mov     qword ptr [rsp + 48h], 0

    mov     rax, qword ptr [rbx + RT_STATE_IO_GET_CURRENT]
    call    rax
    test    rax, rax
    jz      gv_pc_no_current
    mov     qword ptr [rsp + 40h], rax

    lea     rdx, [rsp + 38h]
    mov     ecx, dword ptr [rbx + RT_STATE_IO_PID]
    mov     rax, qword ptr [rbx + RT_STATE_IO_PS_LOOKUP]
    call    rax
    mov     r12d, eax
    test    eax, eax
    js      gv_pc_done
    cmp     qword ptr [rsp + 38h], 0
    je      gv_pc_lookup_empty

    mov     eax, dword ptr [rbx + RT_STATE_IO_SIZE]
    mov     qword ptr [rsp + 20h], rax
    mov     qword ptr [rsp + 28h], 0
    lea     rax, [rsp + 48h]
    mov     qword ptr [rsp + 30h], rax

    cmp     dword ptr [rbx + RT_STATE_IO_OPERATION], 3
    jne     gv_pc_write

    mov     rcx, qword ptr [rsp + 38h]
    mov     rdx, qword ptr [rbx + RT_STATE_IO_ADDRESS]
    mov     r8, qword ptr [rsp + 40h]
    lea     r9, [rbp + RT_REPLY_DATA]
    jmp     gv_pc_call

gv_pc_write:
    mov     rcx, qword ptr [rsp + 40h]
    lea     rdx, [rbx + RT_STATE_IO_DATA]
    mov     r8, qword ptr [rsp + 38h]
    mov     r9, qword ptr [rbx + RT_STATE_IO_ADDRESS]

gv_pc_call:
    mov     rax, qword ptr [rbx + RT_STATE_IO_MM_COPY]
    call    rax
    mov     r12d, eax

    mov     rcx, qword ptr [rsp + 38h]
    mov     rax, qword ptr [rbx + RT_STATE_IO_OB_DEREF]
    call    rax
    jmp     gv_pc_done

gv_pc_no_current:
    mov     r12d, 0C0000001h
    jmp     gv_pc_done

gv_pc_lookup_empty:
    mov     r12d, 0C0000001h

gv_pc_done:
    movsxd  rax, r12d
    mov     qword ptr [rbp + 24], rax
    mov     rax, qword ptr [rsp + 48h]
    mov     ecx, dword ptr [rbx + RT_STATE_IO_SIZE]
    cmp     rax, rcx
    jbe     gv_pc_copied_ok
    mov     eax, ecx
gv_pc_copied_ok:
    mov     dword ptr [rbp + 36], eax
    mov     dword ptr [rbx + RT_STATE_PENDING_IO], 0
    add     rsp, 60h
    pop     r12
    pop     rbp
    pop     rbx
    xor     eax, eax
    ret

gv_io_success:
    mov     dword ptr [r11 + RT_STATE_PENDING_IO], 0
    xor     eax, eax
    ret

gv_io_invalid:
    mov     rax, 8000000000000002h
    mov     qword ptr [r10 + 24], rax
    mov     dword ptr [r11 + RT_STATE_PENDING_IO], 0
    xor     eax, eax
    ret

gv_io_too_small:
    mov     qword ptr [r9], RT_IO_REPLY_SIZE
    mov     rax, 8000000000000005h
    ret

gv_return_invalid:
    mov     rax, 8000000000000002h
    ret

gv_forward:
    db      48h, 0B8h
RuntimeHookGetVariableTarget:
    dq      0
    jmp     rax

ALIGN 16
RuntimeHookSetVariable:
    test    rcx, rcx
    jz      sv_return_invalid
    test    rdx, rdx
    jz      sv_return_invalid

    mov     rax, 4F5891D3B6E7C4A2h
    cmp     qword ptr [rdx], rax
    jne     sv_forward
    mov     rax, 630B9F1D4A5C278Eh
    cmp     qword ptr [rdx + 8], rax
    jne     sv_forward

    db      49h, 0BBh
RuntimeHookSetVariableStateTarget:
    dq      0

    cmp     r9, RT_IO_REQUEST_SIZE
    jb      sv_return_invalid
    mov     r10, qword ptr [rsp + 28h]
    test    r10, r10
    jz      sv_return_invalid

    cmp     dword ptr [r10], 444D4341h
    jne     sv_return_invalid
    cmp     dword ptr [r10 + 4], 1
    jne     sv_return_invalid

    mov     eax, dword ptr [r10 + 8]
    mov     dword ptr [r11 + RT_STATE_IO_OPERATION], eax
    mov     eax, dword ptr [r10 + 12]
    mov     dword ptr [r11 + RT_STATE_IO_SIZE], eax
    mov     rax, qword ptr [r10 + 16]
    mov     qword ptr [r11 + RT_STATE_IO_ADDRESS], rax
    mov     eax, dword ptr [r10 + 24]
    mov     dword ptr [r11 + RT_STATE_IO_PID], eax
    mov     rax, qword ptr [r10 + 32]
    mov     qword ptr [r11 + RT_STATE_IO_PS_LOOKUP], rax
    mov     rax, qword ptr [r10 + 40]
    mov     qword ptr [r11 + RT_STATE_IO_MM_COPY], rax
    mov     rax, qword ptr [r10 + 48]
    mov     qword ptr [r11 + RT_STATE_IO_OB_DEREF], rax
    mov     rax, qword ptr [r10 + 56]
    mov     qword ptr [r11 + RT_STATE_IO_GET_CURRENT], rax

    lea     rdx, [r10 + 64]
    lea     r8, [r11 + RT_STATE_IO_DATA]
    mov     ecx, RT_IO_MAX
sv_copy_data:
    mov     al, byte ptr [rdx]
    mov     byte ptr [r8], al
    inc     rdx
    inc     r8
    dec     ecx
    jnz     sv_copy_data

    mov     dword ptr [r11 + RT_STATE_IO_COPIED], 0
    mov     dword ptr [r11 + RT_STATE_PENDING_IO], 1
    xor     eax, eax
    ret

sv_return_invalid:
    mov     rax, 8000000000000002h
    ret

sv_forward:
    db      48h, 0B8h
RuntimeHookSetVariableTarget:
    dq      0
    jmp     rax

ALIGN 16
RuntimeVirtualNotify:
    push    rbx
    sub     rsp, 20h
    mov     rbx, rdx
    test    rbx, rbx
    jz      vn_done

    mov     rax, qword ptr [rbx + RT_STATE_CONVERT_POINTER]
    test    rax, rax
    jz      vn_done
    xor     ecx, ecx
    mov     rdx, rbx
    call    rax
    test    rax, rax
    js      vn_done

    mov     rax, qword ptr [rbx + RT_STATE_CONVERT_POINTER]
    xor     ecx, ecx
    lea     rdx, [rbx + RT_STATE_ORIGINAL_SET_VARIABLE]
    call    rax
    test    rax, rax
    js      vn_done

    mov     rax, qword ptr [rbx + RT_STATE_CONVERT_POINTER]
    xor     ecx, ecx
    lea     rdx, [rbx + RT_STATE_SELF]
    call    rax
    test    rax, rax
    js      vn_done

    mov     rax, qword ptr [rbx + RT_STATE_ORIGINAL_GET_VARIABLE]
    mov     rdx, qword ptr [rbx + RT_STATE_GET_TARGET_SLOT]
    test    rdx, rdx
    jz      vn_done
    mov     qword ptr [rdx], rax

    mov     rax, qword ptr [rbx + RT_STATE_ORIGINAL_SET_VARIABLE]
    mov     rdx, qword ptr [rbx + RT_STATE_SET_TARGET_SLOT]
    test    rdx, rdx
    jz      vn_done
    mov     qword ptr [rdx], rax

    mov     rax, qword ptr [rbx + RT_STATE_SELF]
    mov     rdx, qword ptr [rbx + RT_STATE_GET_STATE_SLOT]
    test    rdx, rdx
    jz      vn_done
    mov     qword ptr [rdx], rax
    mov     rdx, qword ptr [rbx + RT_STATE_SET_STATE_SLOT]
    test    rdx, rdx
    jz      vn_done
    mov     qword ptr [rdx], rax

vn_done:
    add     rsp, 20h
    pop     rbx
    ret

ALIGN 16
RuntimeHookBlobEnd:

END
