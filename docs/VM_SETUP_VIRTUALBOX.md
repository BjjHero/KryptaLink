# VirtualBox VM Setup for the M4 Tunnel Test

This guide records how to prepare the two Ubuntu peers used by
`VM_TESTING.md`. Links and image sizes were verified on 2026-08-28. Use only
the official Ubuntu and Oracle download sites linked below.

## Image decision

Use the Ubuntu Server 24.04.4 LTS AMD64 installer. It is larger than the
Minimal Cloud image, but it installs directly in VirtualBox and lets us create
the user, SSH service, storage, and networking visibly. Download the ISO once
and use that same file to install both VMs.

The smaller Minimal Cloud image is not the default for this test. It is a QCOW2
disk intended for cloud-init-based deployments. VirtualBox preparation would
require disk conversion plus a cloud-init seed containing the user and SSH key.
That saves download space but introduces unrelated provisioning variables into
the VPN acceptance test.

## Official downloads

Recommended downloads for a Windows Intel/AMD host:

- [Ubuntu Server 24.04.4 LTS AMD64 ISO (direct download, about 3.2 GB)](https://releases.ubuntu.com/24.04.4/ubuntu-24.04.4-live-server-amd64.iso)
- [Ubuntu 24.04.4 release page](https://releases.ubuntu.com/24.04.4/)
- [Ubuntu SHA-256 checksum list](https://releases.ubuntu.com/24.04.4/SHA256SUMS)
- [Oracle VirtualBox downloads](https://www.virtualbox.org/wiki/Downloads)

Optional smaller image, recorded for reference but not recommended for this
manual test:

- [Ubuntu Minimal 24.04 LTS release page](https://cloud-images.ubuntu.com/minimal/releases/noble/release/)
- [Ubuntu Minimal AMD64 QCOW2 image (direct download, about 253 MB)](https://cloud-images.ubuntu.com/minimal/releases/noble/release/ubuntu-24.04-minimal-cloudimg-amd64.img)
- [Ubuntu Minimal SHA-256 checksum list](https://cloud-images.ubuntu.com/minimal/releases/noble/release/SHA256SUMS)

Do not download the ARM64 image for an ordinary Intel or AMD Windows PC. AMD64
is the correct label for both 64-bit Intel and 64-bit AMD processors.

## Step 1 - Install VirtualBox

1. Open the official VirtualBox download page.
2. Under **VirtualBox platform packages**, choose **Windows hosts**.
3. Run the installer and accept the VirtualBox networking components.
4. The Extension Pack is not required for this test.

## Step 2 - Download and verify Ubuntu

Download `ubuntu-24.04.4-live-server-amd64.iso` once. In PowerShell, calculate
its SHA-256 digest:

```powershell
Get-FileHash -Algorithm SHA256 -LiteralPath "C:\path\to\ubuntu-24.04.4-live-server-amd64.iso"
```

Open the official Ubuntu `SHA256SUMS` link above and confirm the displayed hash
for `ubuntu-24.04.4-live-server-amd64.iso` exactly matches PowerShell's result.
Do not install an image whose checksum differs.

## Step 3 - Create VM A

1. In VirtualBox, select **New**.
2. Name the VM `KryptaLink-A`.
3. Select the downloaded Ubuntu ISO.
4. Set the guest type to **Linux** and version to **Ubuntu (64-bit)**.
5. Allocate 2 virtual CPUs and 2048 MB RAM.
6. Create a 15 GB dynamically allocated virtual disk. The disk file grows only
   as data is written; it does not immediately consume 15 GB.
7. Finish VM creation and open **Settings > Network**.
8. Set Adapter 1 to **NAT** for Ubuntu package downloads.
9. Enable Adapter 2 and set it to **Host-only Adapter**. Both VMs must use the
   same host-only network.
10. Leave **Cable Connected** enabled on both adapters.

### If Adapter 2 is not visible

Adapter 2 is not offered in the initial **Create Virtual Machine** wizard. First
finish creating the VM, then:

1. Shut the VM down completely. Do not leave it running, paused, or in a saved
   state.
2. Return to the main VirtualBox Manager window.
3. Select `KryptaLink-A` in the VM list.
4. Open **Settings > Network**.
5. Switch the settings window to **Expert Mode** if only Adapter 1 is shown.
   In the VirtualBox version used for this test, Expert Mode exposes the
   additional adapter tabs.
6. Select the **Adapter 2** tab, check **Enable Network Adapter**, and set
   **Attached to** to **Host-Only Adapter**.

If **Host-Only Adapter** is absent from the **Attached to** list, create the
host-only network first:

1. Close the VM settings window.
2. In VirtualBox Manager open **File > Tools > Network**. Some VirtualBox
   layouts show **Tools > Network** in the left sidebar instead.
3. Open **Host-only Networks** and select **Create**.
4. Leave its DHCP server enabled so the host and both VMs receive addresses
   automatically.
5. Return to the powered-off VM's **Settings > Network > Adapter 2** and select
   the newly created host-only adapter.

Repeat the Adapter 2 selection for `KryptaLink-B`, choosing the same host-only
network. This is a virtual network card; the Windows computer does not need a
second physical Ethernet adapter.

## Step 4 - Install Ubuntu on VM A

1. Start `KryptaLink-A` and boot from the ISO.
2. Choose the normal Ubuntu Server installer.
3. When offered an installation type, choose the minimized Ubuntu Server
   installation.
4. Use the whole virtual disk. This affects only the new VM disk.
5. Set hostname `krypta-a`.
6. Create a normal administrative user. Record the username locally; do not
   send its password in chat.
7. Enable **Install OpenSSH server**.
8. Do not select optional server snaps.
9. Complete installation, reboot, and eject the ISO if VirtualBox does not do
   so automatically.

Keep Ubuntu login names simple and portable: lowercase letters and numbers,
with a dash or underscore when separation is needed. Ubuntu 24.04's default
`adduser` policy does not accept a period without an override. For example,
keep `userb`, or use `user-b`; do not rename it to `user.b`. The VM hostname
`krypta-b` already provides the visible peer identity, and VM A and VM B do not
need matching login-name formats.

## Step 5 - Create VM B

Repeat Steps 3 and 4 using:

- VM name `KryptaLink-B`
- Hostname `krypta-b`
- The same downloaded ISO
- The same NAT plus host-only network arrangement

Installing the second VM independently consumes a few more gigabytes than a
linked clone, but it guarantees independent machine IDs, DHCP identities, and
SSH host keys. This is safer and simpler for the first acceptance test.

## Step 6 - Update and install required packages

Run on both VMs:

```bash
sudo apt update
sudo apt upgrade
sudo apt install build-essential cmake ninja-build git clang iproute2 iputils-ping openssh-server
```

No required package is optional. If any package fails to install, stop and
record the error instead of continuing with a partial environment.

### If the Ubuntu username was forgotten

The username can be inspected without changing the account or password:

1. Reboot the VM.
2. Hold **Shift** during BIOS-style startup, or press **Esc** repeatedly during
   UEFI startup, until the GRUB menu appears.
3. Select **Advanced options for Ubuntu**.
4. Select the entry ending in **(recovery mode)**.
5. Select **root - Drop to root shell prompt**.
6. List normal interactive accounts:

   ```bash
   getent passwd | awk -F: '$3 >= 1000 && $3 < 65534 {print $1, $6}'
   ```

   For a simple installation, listing `/home` is also usually sufficient:

   ```bash
   ls -1 /home
   ```

7. Record the username, then run `reboot` and log in normally. These lookup
   commands do not reset or expose the user's password.

## Step 7 - Verify networking and TUN support

Run on each VM:

```bash
hostname
ip -brief address
systemctl is-active ssh
test -c /dev/net/tun && echo "TUN available"
```

Record the host-only IPv4 address from `ip -brief address`. It will usually be
on the second Ethernet interface. Do not use `127.0.0.1`, the future
`10.77.0.x` TUN addresses, or a NAT address shared in appearance by both VMs.

From VM A, verify the host-only address of VM B is reachable:

```bash
ping -c 4 <VM_B_HOST_ONLY_IP>
```

From VM B:

```bash
ping -c 4 <VM_A_HOST_ONLY_IP>
```

### Copy and paste with an Ubuntu Server VM

Ubuntu Server uses a text-only Linux console. VirtualBox shared clipboard
requires Guest Additions and a graphical Linux clipboard service, so selecting
**Devices > Shared Clipboard > Bidirectional** does not provide normal clipboard
paste at this server console. Do not install a desktop environment merely to
copy commands; it adds substantial size and is unrelated to the VPN test.

Instead, type this short command at the VM console to obtain its host-only IP:

```bash
ip -4 -brief address
```

Then connect from Windows PowerShell using the normal VM password:

```powershell
ssh <USER>@<VM_HOST_ONLY_IP>
```

After login, the PowerShell or Windows Terminal window is the VM shell. Paste
commands there with **Ctrl+V** in Windows Terminal or right-click in the classic
PowerShell console. This needs no VirtualBox Guest Additions. Exit the remote
shell with:

```bash
exit
```

Once Step 8 installs the dedicated key, use `ssh -i` instead of password
authentication as documented below.

## Step 8 - Prepare SSH access

Use a dedicated Ed25519 key on the Windows development machine. Never send the
private key or its contents in chat. Install only its public key in the normal
user's `~/.ssh/authorized_keys` file on each VM.

### 8.1 Check the Windows SSH client

Open PowerShell and run:

```powershell
ssh -V
ssh-keygen -?
```

An OpenSSH version and the `ssh-keygen` usage text confirm that the Windows
OpenSSH Client is installed. If either command is missing, stop and install the
Windows **OpenSSH Client** optional feature before continuing.

### 8.2 Generate a dedicated key

Run in PowerShell:

```powershell
$KryptaKeyDirectory = Join-Path $env:USERPROFILE ".ssh"
$KryptaKeyPath = Join-Path $KryptaKeyDirectory "kryptalink_vm_lab"
New-Item -ItemType Directory -Force -Path $KryptaKeyDirectory | Out-Null
ssh-keygen -t ed25519 -a 100 -f $KryptaKeyPath -C "kryptalink-vm-lab"
```

`ssh-keygen` asks for a passphrase. A passphrase is safer, but it must be
unlocked interactively for later automated connections. For this isolated,
host-only lab, an empty passphrase is acceptable only if this is a new,
dedicated temporary key and it will not be reused elsewhere. Press Enter twice
to use an empty passphrase.

The command creates two different files:

- `kryptalink_vm_lab` is the private key. Never display, copy into chat, email,
  or commit this file.
- `kryptalink_vm_lab.pub` is the public key. This is the only key content that
  is installed on the VMs.

Confirm both files exist and display only the public-key fingerprint:

```powershell
Get-Item -LiteralPath $KryptaKeyPath
Get-Item -LiteralPath "$KryptaKeyPath.pub"
ssh-keygen -lf "$KryptaKeyPath.pub"
```

### 8.3 Record each VM's SSH host fingerprint

At the local VirtualBox console of each VM, run:

```bash
sudo ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
```

Record which SHA-256 fingerprint belongs to `krypta-a` and which belongs to
`krypta-b`. A host fingerprint identifies the VM server; it is different from
the client key generated in the previous step.

### 8.4 Install the public key on VM A

In the same PowerShell window, replace the example values with the Step 7
host-only address and the recovered Ubuntu username:

```powershell
$KryptaVmA = "192.168.56.101"
$KryptaUserA = "your-ubuntu-username"
Get-Content -Raw -LiteralPath "$KryptaKeyPath.pub" |
    ssh "${KryptaUserA}@${KryptaVmA}" 'umask 077; mkdir -p ~/.ssh; cat >> ~/.ssh/authorized_keys'
```

On the first connection, SSH displays the server fingerprint. Compare it with
the `krypta-a` fingerprint recorded at its VirtualBox console. Type `yes` only
when it matches, then enter the normal VM user's password. The password is used
only for this initial public-key installation and must not be sent in chat.

Run the command only once. Repeating it appends a duplicate public-key line.

### 8.5 Install the public key on VM B

Repeat with VM B's values:

```powershell
$KryptaVmB = "192.168.56.102"
$KryptaUserB = "your-ubuntu-username"
Get-Content -Raw -LiteralPath "$KryptaKeyPath.pub" |
    ssh "${KryptaUserB}@${KryptaVmB}" 'umask 077; mkdir -p ~/.ssh; cat >> ~/.ssh/authorized_keys'
```

Compare the first-connection fingerprint with the fingerprint recorded locally
on `krypta-b`, then enter VM B's normal user password.

### 8.6 Verify key-only access

Verify both connections from PowerShell:

```powershell
ssh -o PasswordAuthentication=no -i $KryptaKeyPath "${KryptaUserA}@${KryptaVmA}" hostname
ssh -o PasswordAuthentication=no -i $KryptaKeyPath "${KryptaUserB}@${KryptaVmB}" hostname
```

The expected outputs are `krypta-a` and `krypta-b` respectively. The
`PasswordAuthentication=no` option proves that the key works instead of
silently falling back to a password.

Finally, print the path that must be supplied for the acceptance test:

```powershell
$KryptaKeyPath
```

Send the resulting path, but never the private key or its contents.

### 8.7 Load a passphrase-protected key into Windows SSH Agent

If the dedicated key has a passphrase, do not disclose it. Load the key into
Windows SSH Agent so later SSH commands can use the unlocked key without
receiving the passphrase.

First inspect the service in a normal PowerShell window:

```powershell
Get-Service -Name ssh-agent
```

If it is stopped or disabled, open **PowerShell as Administrator** and run:

```powershell
Set-Service -Name ssh-agent -StartupType Manual
Start-Service -Name ssh-agent
Get-Service -Name ssh-agent
```

Close the Administrator window. In the normal PowerShell window, load the key:

```powershell
$KryptaKeyPath = Join-Path $env:USERPROFILE ".ssh\kryptalink_vm_lab"
ssh-add $KryptaKeyPath
```

Enter the passphrase only at the local prompt. The exact filename is
`kryptalink_vm_lab`; do not insert backslashes before its underscores.

Confirm the agent holds the key:

```powershell
ssh-add -l
```

`Error connecting to agent: No such file or directory` means the agent service
is not running. It does not mean the key or passphrase is invalid. If Windows
rejects `Set-Service` or `Start-Service`, record the exact error and stop rather
than changing unrelated services.

### 8.8 Reset only the dedicated lab key

Use this procedure to replace `kryptalink_vm_lab` with a new key that has no
passphrase. It must not delete or modify any other SSH identity.

If the old public key was already installed, log into each VM with its normal
username and password. Back up `authorized_keys`, then remove only the line
whose comment is `kryptalink-vm-lab`:

```bash
test -f ~/.ssh/authorized_keys && \
  cp ~/.ssh/authorized_keys ~/.ssh/authorized_keys.before-kryptalink-reset
sed -i '/ kryptalink-vm-lab$/d' ~/.ssh/authorized_keys
```

In Windows PowerShell, resolve and verify the exact dedicated-key paths:

```powershell
$KryptaKeyPath = [System.IO.Path]::GetFullPath(
    (Join-Path $env:USERPROFILE ".ssh\kryptalink_vm_lab")
)
$KryptaPublicKeyPath = "$KryptaKeyPath.pub"
$KryptaExpectedPath = [System.IO.Path]::GetFullPath(
    "C:\Users\Lee\.ssh\kryptalink_vm_lab"
)

if ($KryptaKeyPath -ne $KryptaExpectedPath) {
    throw "Refusing unexpected key path: $KryptaKeyPath"
}

Get-Item -LiteralPath $KryptaKeyPath, $KryptaPublicKeyPath
```

Confirm the two displayed files are exactly `kryptalink_vm_lab` and
`kryptalink_vm_lab.pub`. Remove the old private key from the running agent,
then delete only that verified pair:

```powershell
ssh-add -d $KryptaKeyPath
Remove-Item -LiteralPath $KryptaKeyPath
Remove-Item -LiteralPath $KryptaPublicKeyPath
```

If `ssh-add -d` says the identity is not present, the file deletion may still
continue. Confirm that only the dedicated pair is gone:

```powershell
Test-Path -LiteralPath $KryptaKeyPath
Test-Path -LiteralPath $KryptaPublicKeyPath
```

Both results should be `False`. Generate the replacement:

```powershell
ssh-keygen -t ed25519 -a 100 -f $KryptaKeyPath -C "kryptalink-vm-lab"
```

At `Enter passphrase`, press Enter without typing. At `Enter same passphrase
again`, press Enter again. Then repeat Steps 8.3 through 8.6 to verify host
fingerprints, install the new public key, and test key-only access. A key with
no passphrase does not need to be loaded with `ssh-add`; later SSH commands can
read it directly using `-i $KryptaKeyPath`.

## Step 9 - Take clean snapshots

Shut down both VMs. In VirtualBox, take a snapshot of each named
`clean-m4-prerequisites`. This is the safe state to restore if routing or
privileged test configuration goes wrong.

## Information to provide before testing

Send only:

- VM A host-only IP
- VM B host-only IP
- SSH username or usernames
- The local filesystem path to the dedicated private key, not its contents
- Explicit permission to connect over SSH and use `sudo` for the documented
  TUN, address, link, process, and UDP-port operations

Do not send VM passwords, private keys, recovery codes, or other secrets.

After that approval, continue with `VM_TESTING.md`. No GitHub push is needed;
the local committed source will be streamed to the VMs through SSH.
