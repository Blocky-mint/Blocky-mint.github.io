; Assemble & link (zero libc):
;   nasm -f elf64 netdiag_tfo.asm -o netdiag_tfo.o
;   ld netdiag_tfo.o -o netdiag_tfo
; Usage:
;   ./netdiag_tfo tfo 1.1.1.1 80
;   ./netdiag_tfo tcp 1.1.1.1 80
;   ./netdiag_tfo udp 1.1.1.1 53

bits 64
default rel

%define SYS_WRITE             1
%define SYS_CLOSE             3
%define SYS_SOCKET            41
%define SYS_CONNECT           42
%define SYS_SENDTO            44
%define SYS_RECVFROM          45
%define SYS_SETSOCKOPT        54
%define SYS_EXIT              60
%define SYS_CLOCK_GETTIME     228

%define CLOCK_MONOTONIC       1
%define AF_INET               2
%define SOCK_STREAM           1
%define SOCK_DGRAM            2
%define IPPROTO_TCP           6
%define IPPROTO_UDP           17
%define SOL_SOCKET            1
%define SO_RCVTIMEO           20
%define SO_SNDTIMEO           21
%define TCP_NODELAY           1
%define MSG_FASTOPEN          0x20000000

%define MODE_TFO              0
%define MODE_TCP              1
%define MODE_UDP              2

section .data
sockaddr:
    dw AF_INET
    dw 0
    dd 0
    dq 0

timeval_3s:
    dq 3
    dq 0

int_one:
    dd 1

dns_query:
    db 0x53, 0x50
    db 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    db 7, "example", 3, "com", 0
    db 0x00, 0x01, 0x00, 0x01
dns_query_len equ $ - dns_query

http_head:
    db "HEAD / HTTP/1.1", 13, 10
    db "Host: probe.local", 13, 10
    db "Connection: close", 13, 10, 13, 10
http_head_len equ $ - http_head

section .rodata
msg_usage:      db "Usage: netdiag_tfo <tfo|tcp|udp> <ipv4> <port>", 10
msg_usage_len   equ $ - msg_usage
msg_bad_arg:    db "[ERR] Invalid mode, IPv4, or port.", 10
msg_bad_arg_len equ $ - msg_bad_arg
msg_ok_pre:     db "[OK] bytes="
msg_ok_pre_len  equ $ - msg_ok_pre
msg_rtt_mid:    db " rtt_us="
msg_rtt_mid_len equ $ - msg_rtt_mid
msg_err_pre:    db "[ERR] syscall failed, errno="
msg_err_pre_len equ $ - msg_err_pre
msg_eof:        db "[ERR] peer closed without payload (0 bytes)", 10
msg_eof_len     equ $ - msg_eof
msg_txid:       db "[ERR] UDP DNS transaction ID mismatch", 10
msg_txid_len    equ $ - msg_txid
newline:        db 10

section .bss
ts_start:   resq 2
ts_end:     resq 2
rx_buf:     resb 4096
num_buf:    resb 32
num_buf_end:

section .text
global _start

_start:
    mov r12, -1
    cmp qword [rsp], 4
    jl .usage_exit

    mov rdi, [rsp + 16]
    cmp byte [rdi], 't'
    jne .chk_udp
    cmp byte [rdi + 1], 'f'
    jne .chk_tcp
    cmp byte [rdi + 2], 'o'
    jne .bad_args
    cmp byte [rdi + 3], 0
    jne .bad_args
    mov r14, MODE_TFO
    jmp .parse_addr

.chk_tcp:
    cmp byte [rdi + 1], 'c'
    jne .bad_args
    cmp byte [rdi + 2], 'p'
    jne .bad_args
    cmp byte [rdi + 3], 0
    jne .bad_args
    mov r14, MODE_TCP
    jmp .parse_addr

.chk_udp:
    cmp byte [rdi], 'u'
    jne .bad_args
    cmp byte [rdi + 1], 'd'
    jne .bad_args
    cmp byte [rdi + 2], 'p'
    jne .bad_args
    cmp byte [rdi + 3], 0
    jne .bad_args
    mov r14, MODE_UDP

.parse_addr:
    mov rdi, [rsp + 24]
    call parse_ipv4
    test eax, eax
    jnz .bad_args

    mov rdi, [rsp + 32]
    call parse_port
    test eax, eax
    jnz .bad_args

    mov rdi, AF_INET
    cmp r14, MODE_UDP
    je .mk_udp
    mov rsi, SOCK_STREAM
    mov rdx, IPPROTO_TCP
    jmp .do_socket
.mk_udp:
    mov rsi, SOCK_DGRAM
    mov rdx, IPPROTO_UDP
.do_socket:
    mov rax, SYS_SOCKET
    syscall
    cmp rax, 0
    jl .sys_err
    mov r12, rax

    mov rax, SYS_SETSOCKOPT
    mov rdi, r12
    mov rsi, SOL_SOCKET
    mov rdx, SO_RCVTIMEO
    lea r10, [timeval_3s]
    mov r8, 16
    syscall
    cmp rax, 0
    jl .sys_err

    mov rax, SYS_SETSOCKOPT
    mov rdi, r12
    mov rsi, SOL_SOCKET
    mov rdx, SO_SNDTIMEO
    lea r10, [timeval_3s]
    mov r8, 16
    syscall
    cmp rax, 0
    jl .sys_err

    cmp r14, MODE_UDP
    je .dispatch_udp

    mov rax, SYS_SETSOCKOPT
    mov rdi, r12
    mov rsi, IPPROTO_TCP
    mov rdx, TCP_NODELAY
    lea r10, [int_one]
    mov r8, 4
    syscall
    cmp rax, 0
    jl .sys_err

    mov rax, SYS_CLOCK_GETTIME
    mov rdi, CLOCK_MONOTONIC
    lea rsi, [ts_start]
    syscall

    cmp r14, MODE_TFO
    je .dispatch_tfo

    mov rax, SYS_CONNECT
    mov rdi, r12
    lea rsi, [sockaddr]
    mov rdx, 16
    syscall
    cmp rax, 0
    jl .sys_err

    mov rax, SYS_SENDTO
    mov rdi, r12
    lea rsi, [http_head]
    mov rdx, http_head_len
    xor r10, r10
    xor r8, r8
    xor r9, r9
    syscall
    cmp rax, 0
    jl .sys_err
    jmp .wait_reply

.dispatch_tfo:
    mov rax, SYS_SENDTO
    mov rdi, r12
    lea rsi, [http_head]
    mov rdx, http_head_len
    mov r10, MSG_FASTOPEN
    lea r8, [sockaddr]
    mov r9, 16
    syscall
    cmp rax, 0
    jl .sys_err
    jmp .wait_reply

.dispatch_udp:
    mov rax, SYS_CLOCK_GETTIME
    mov rdi, CLOCK_MONOTONIC
    lea rsi, [ts_start]
    syscall

    mov rax, SYS_SENDTO
    mov rdi, r12
    lea rsi, [dns_query]
    mov rdx, dns_query_len
    xor r10, r10
    lea r8, [sockaddr]
    mov r9, 16
    syscall
    cmp rax, 0
    jl .sys_err

.wait_reply:
    mov rax, SYS_RECVFROM
    mov rdi, r12
    lea rsi, [rx_buf]
    mov rdx, 4096
    xor r10, r10
    xor r8, r8
    xor r9, r9
    syscall
    cmp rax, 0
    jl .sys_err
    jz .peer_eof
    mov r13, rax

    mov rax, SYS_CLOCK_GETTIME
    mov rdi, CLOCK_MONOTONIC
    lea rsi, [ts_end]
    syscall

    cmp r14, MODE_UDP
    jne .calc_rtt
    cmp r13, 2
    jl .bad_txid
    cmp word [rx_buf], 0x5053
    jne .bad_txid

.calc_rtt:
    mov rax, [ts_end]
    sub rax, [ts_start]
    mov rbx, [ts_end + 8]
    sub rbx, [ts_start + 8]
    cmp rbx, 0
    jge .ns_ready
    add rbx, 1000000000
    dec rax
.ns_ready:
    imul rax, rax, 1000000
    mov rcx, rax
    mov rax, rbx
    xor rdx, rdx
    mov r8, 1000
    div r8
    add rax, rcx
    mov r15, rax

    lea rsi, [msg_ok_pre]
    mov rdx, msg_ok_pre_len
    call write_stdout
    mov rax, r13
    call u64_to_ascii
    call write_stdout
    lea rsi, [msg_rtt_mid]
    mov rdx, msg_rtt_mid_len
    call write_stdout
    mov rax, r15
    call u64_to_ascii
    call write_stdout
    lea rsi, [newline]
    mov rdx, 1
    call write_stdout

    xor rdi, rdi
    jmp .cleanup_exit

.usage_exit:
    lea rsi, [msg_usage]
    mov rdx, msg_usage_len
    call write_stdout
    mov rdi, 2
    jmp .cleanup_exit

.bad_args:
    lea rsi, [msg_bad_arg]
    mov rdx, msg_bad_arg_len
    call write_stdout
    mov rdi, 2
    jmp .cleanup_exit

.peer_eof:
    lea rsi, [msg_eof]
    mov rdx, msg_eof_len
    call write_stdout
    mov rdi, 1
    jmp .cleanup_exit

.bad_txid:
    lea rsi, [msg_txid]
    mov rdx, msg_txid_len
    call write_stdout
    mov rdi, 1
    jmp .cleanup_exit

.sys_err:
    neg rax
    mov r13, rax
    lea rsi, [msg_err_pre]
    mov rdx, msg_err_pre_len
    call write_stdout
    mov rax, r13
    call u64_to_ascii
    call write_stdout
    lea rsi, [newline]
    mov rdx, 1
    call write_stdout
    mov rdi, 1

.cleanup_exit:
    push rdi
    cmp r12, 0
    jl .skip_close
    mov rax, SYS_CLOSE
    mov rdi, r12
    syscall
.skip_close:
    pop rdi
    mov rax, SYS_EXIT
    syscall

write_stdout:
    mov rdi, 1
    mov rax, SYS_WRITE
    syscall
    ret

u64_to_ascii:
    lea rdi, [num_buf_end]
    mov rcx, 10
    test rax, rax
    jnz .u_loop
    dec rdi
    mov byte [rdi], '0'
    jmp .u_done
.u_loop:
    test rax, rax
    jz .u_done
    xor rdx, rdx
    div rcx
    add dl, '0'
    dec rdi
    mov [rdi], dl
    jmp .u_loop
.u_done:
    mov rsi, rdi
    lea rdx, [num_buf_end]
    sub rdx, rsi
    ret

parse_ipv4:
    lea rsi, [sockaddr + 4]
    xor ecx, ecx
.ip_octet:
    xor eax, eax
    xor edx, edx
.ip_digit:
    mov bl, [rdi]
    cmp bl, '.'
    je .ip_dot
    test bl, bl
    jz .ip_end
    cmp bl, '0'
    jb .ip_fail
    cmp bl, '9'
    ja .ip_fail
    sub bl, '0'
    imul eax, eax, 10
    movzx ebx, bl
    add eax, ebx
    cmp eax, 255
    ja .ip_fail
    inc edx
    inc rdi
    jmp .ip_digit
.ip_dot:
    test edx, edx
    jz .ip_fail
    cmp ecx, 3
    jae .ip_fail
    mov [rsi + rcx], al
    inc ecx
    inc rdi
    jmp .ip_octet
.ip_end:
    test edx, edx
    jz .ip_fail
    cmp ecx, 3
    jne .ip_fail
    mov [rsi + rcx], al
    xor eax, eax
    ret
.ip_fail:
    mov eax, -1
    ret

parse_port:
    xor eax, eax
    xor edx, edx
.p_loop:
    mov bl, [rdi]
    test bl, bl
    jz .p_end
    cmp bl, '0'
    jb .p_fail
    cmp bl, '9'
    ja .p_fail
    sub bl, '0'
    imul eax, eax, 10
    movzx ebx, bl
    add eax, ebx
    cmp eax, 65535
    ja .p_fail
    inc edx
    inc rdi
    jmp .p_loop
.p_end:
    test edx, edx
    jz .p_fail
    test eax, eax
    jz .p_fail
    xchg al, ah
    mov [sockaddr + 2], ax
    xor eax, eax
    ret
.p_fail:
    mov eax, -1
    ret
