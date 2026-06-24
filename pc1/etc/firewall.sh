#!/bin/bash
# =============================================================
# Script de Firewall e SNAT - PC1 (Gateway)
# Disciplina: Segurança de Sistemas - 2026/1
# Rede interna: 172.16.5.0/24  |  Interface interna: eth0
# Interface externa: eth1
#
# JUSTIFICATIVA DO FTP - PORTAS 20 E 21:
# O FTP no modo ativo usa duas portas:
#   - Porta 21 (controle): o cliente conecta aqui para enviar
#     comandos como login, LIST, RETR, STOR.
#   - Porta 20 (dados): o servidor abre uma conexão DE VOLTA
#     ao cliente nesta porta para transferir os arquivos.
# Sem liberar a porta 20, o FTP conecta e autentica normalmente
# (porta 21), mas trava ao tentar listar diretórios ou
# transferir arquivos, pois o canal de dados não consegue ser
# estabelecido. Por isso ambas as portas são necessárias
# para um funcionamento completo do FTP ativo.
# =============================================================

# ------------------------------------------------------------------
# a) Limpar todas as regras das tabelas filter, nat e mangle
# ------------------------------------------------------------------
iptables -F
iptables -t nat -F
iptables -t mangle -F

echo "[+] Regras limpas."

# ------------------------------------------------------------------
# b) Política padrão DROP para INPUT, FORWARD e OUTPUT
# ------------------------------------------------------------------
iptables -P INPUT DROP
iptables -P FORWARD DROP
iptables -P OUTPUT DROP

echo "[+] Políticas padrão definidas como DROP."

# ------------------------------------------------------------------
# Permitir loopback (necessário para o sistema funcionar)
# ------------------------------------------------------------------
iptables -A INPUT  -i lo -j ACCEPT
iptables -A OUTPUT -o lo -j ACCEPT

# ------------------------------------------------------------------
# Permitir conexões já estabelecidas / relacionadas (stateful)
# ------------------------------------------------------------------
iptables -A INPUT   -m state --state ESTABLISHED,RELATED -j ACCEPT
iptables -A OUTPUT  -m state --state ESTABLISHED,RELATED -j ACCEPT
iptables -A FORWARD -m state --state ESTABLISHED,RELATED -j ACCEPT

# ------------------------------------------------------------------
# c) Rede interna acessa HTTP (80), HTTPS (443), SMTP (25) e IMAP (143)
# ------------------------------------------------------------------
iptables -A FORWARD -i eth0 -o eth1 \
         -s 172.16.5.0/24 -p tcp --dport 80 \
         -m state --state NEW,ESTABLISHED -j ACCEPT

iptables -A FORWARD -i eth0 -o eth1 \
         -s 172.16.5.0/24 -p tcp --dport 443 \
         -m state --state NEW,ESTABLISHED -j ACCEPT

iptables -A FORWARD -i eth0 -o eth1 \
         -s 172.16.5.0/24 -p tcp --dport 25 \
         -m state --state NEW,ESTABLISHED -j ACCEPT

iptables -A FORWARD -i eth0 -o eth1 \
         -s 172.16.5.0/24 -p tcp --dport 143 \
         -m state --state NEW,ESTABLISHED -j ACCEPT

echo "[+] Acesso HTTP/HTTPS/SMTP/IMAP da rede interna: LIBERADO."

# ------------------------------------------------------------------
# d) Aceitar conexões FTP somente da rede interna
#    Porta 21: canal de controle (login, comandos)
#    Porta 20: canal de dados no modo ativo (transferência de arquivos)
#    Ambas as portas são necessárias para o FTP ativo funcionar
#    completamente. Sem a porta 20, o FTP conecta mas não transfere.
# ------------------------------------------------------------------
modprobe ip_conntrack_ftp 2>/dev/null || true
modprobe nf_conntrack_ftp 2>/dev/null || true

# Porta 21 - controle - FTP direto no PC1
iptables -A INPUT -i eth0 -s 172.16.5.0/24 \
         -p tcp --dport 21 \
         -m state --state NEW,ESTABLISHED -j ACCEPT

# Porta 20 - dados - FTP direto no PC1
iptables -A INPUT -i eth0 -s 172.16.5.0/24 \
         -p tcp --dport 20 \
         -m state --state NEW,ESTABLISHED -j ACCEPT

# Porta 21 - controle - FTP via FORWARD para servidores externos
iptables -A FORWARD -i eth0 -o eth1 \
         -s 172.16.5.0/24 -p tcp --dport 21 \
         -m state --state NEW,ESTABLISHED -j ACCEPT

# Porta 20 - dados - FTP via FORWARD para servidores externos
iptables -A FORWARD -i eth0 -o eth1 \
         -s 172.16.5.0/24 -p tcp --dport 20 \
         -m state --state NEW,ESTABLISHED -j ACCEPT

echo "[+] Conexões FTP (portas 20 e 21) da rede interna: LIBERADAS."

# ------------------------------------------------------------------
# e) Proibir acesso FTP (portas 20 e 21) pelo PC5 (172.16.5.5)
#    Regras inseridas na posição 1 (-I) para terem precedência
#    sobre as regras gerais de permissão FTP acima.
#    O iptables processa regras em ordem: a primeira que combinar
#    é aplicada. Por isso o DROP do PC5 deve vir primeiro.
# ------------------------------------------------------------------
iptables -I INPUT 1 -i eth0 -s 172.16.5.5 \
         -p tcp --dport 21 -j DROP

iptables -I INPUT 2 -i eth0 -s 172.16.5.5 \
         -p tcp --dport 20 -j DROP

iptables -I FORWARD 1 -i eth0 -s 172.16.5.5 \
         -p tcp --dport 21 -j DROP

iptables -I FORWARD 2 -i eth0 -s 172.16.5.5 \
         -p tcp --dport 20 -j DROP

echo "[+] Acesso FTP do PC5 (172.16.5.5): BLOQUEADO."

# ------------------------------------------------------------------
# f) Aceitar conexões SSH somente da rede interna (porta 22)
# ------------------------------------------------------------------
iptables -A INPUT -i eth0 -s 172.16.5.0/24 \
         -p tcp --dport 22 \
         -m state --state NEW,ESTABLISHED -j ACCEPT

echo "[+] Conexões SSH da rede interna: LIBERADAS."

# ------------------------------------------------------------------
# g) PC1 aceita pacotes ICMP da rede interna (ping)
# ------------------------------------------------------------------
iptables -A INPUT  -i eth0 -s 172.16.5.0/24 -p icmp -j ACCEPT
iptables -A OUTPUT -o eth0 -d 172.16.5.0/24 -p icmp -j ACCEPT
iptables -A OUTPUT -o eth1 -p icmp -j ACCEPT
iptables -A INPUT -i eth1 -p icmp -j ACCEPT

echo "[+] ICMP da rede interna para o PC1: LIBERADO."

# ------------------------------------------------------------------
# h) SNAT - mascarar IPs da rede interna com o IP externo do PC1
#    Pacotes saindo por eth1 com origem na rede interna terão
#    seu IP de origem substituído por 10.0.0.1 (IP do PC1 na eth1)
# ------------------------------------------------------------------
iptables -t nat -A POSTROUTING -o eth1 \
         -s 172.16.5.0/24 -j MASQUERADE

echo "[+] SNAT (MASQUERADE) configurado na interface eth1."

# ------------------------------------------------------------------
# Permitir que o PC1 acesse a Internet via eth1
# ------------------------------------------------------------------
iptables -A OUTPUT -o eth1 -p tcp \
         -m multiport --dports 80,443,25,143,21,20 \
         -m state --state NEW,ESTABLISHED -j ACCEPT

iptables -A OUTPUT -o eth1 -p udp --dport 53 -j ACCEPT
iptables -A INPUT  -i eth1 -p udp --sport 53 -j ACCEPT

# ------------------------------------------------------------------
echo ""
echo "===== Regras de Firewall aplicadas com sucesso! ====="
echo ""
iptables -L -v --line-numbers
echo ""
echo "=== NAT ==="
iptables -t nat -L -v --line-numbers
