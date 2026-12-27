#!/bin/bash

HELPER="172.31.2.71"
KEY="$HOME/.ssh/access_audit_helper"

SSH="ssh -i $KEY -o BatchMode=yes -o ConnectTimeout=5 ubuntu@$HELPER"

echo "================================"
echo "       ACCESS AUDIT REPORT"
echo "================================"

echo ""
echo "1. CHECKING HELPER CONNECTION"
$SSH "hostname"

echo ""
echo "2. CHECKING USERS"
$SSH "getent passwd | grep -E '^(fin|hr|sup)'"

echo ""
echo "3. CHECKING GROUPS"
$SSH "getent group finance"
$SSH "getent group hr"
$SSH "getent group support"

echo ""
echo "4. CHECKING SUDO GROUP"
$SSH "getent group sudo"

echo ""
echo "5. CHECKING SHARED FOLDERS"
$SSH "ls -ld /shared/finance /shared/hr /shared/support"

echo ""
echo "6. CHECKING SUDO PRIVILEGES"

for user in fin01 fin02 fin03 fin04 hr01 hr02 hr03 sup01 sup02 sup03
do
    echo "Checking $user"
    $SSH "sudo -l -U $user 2>/dev/null"
done

echo ""
echo "7. CHECKING WORLD-WRITABLE FILES AND DIRECTORIES"

echo ""
echo "8. CHECKING SSH PERMISSIONS"

echo "Checking app private key:"
ls -l "$KEY"

echo "Checking helper SSH directory:"
$SSH "ls -ld ~/.ssh"

echo "Checking helper authorized_keys:"
$SSH "ls -l ~/.ssh/authorized_keys"
$SSH "find /home /shared -xdev \( -type f -o -type d \) -perm -0002 -print 2>/dev/null"

echo ""
echo "================================"
echo "       AUDIT COMPLETED"
echo "================================"
