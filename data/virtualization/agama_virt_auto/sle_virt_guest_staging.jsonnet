local repo = '{{INCIDENT_REPO}}';
local urls = if repo != '' then std.split(repo, ',') else [];
{
  product: {
    id: '{{AGAMA_PRODUCT_ID}}',
    registrationCode: '{{SCC_REGCODE}}',
    addons: []
  },
  bootloader: {
    stopOnBootMenu: false,
    extraKernelParams: 'console=ttyS0,115200 console=tty0'
  },
  user: {
    fullName: 'Bernhard M. Wiedemann',
    password: '$6$0bUrc6YvA/qw$h1Z3pzadaxmc/KgcHRSEcYoU1ShVNymoXBaRAQZJ4ozVhTbCvdAMbGQrQAAX7cC9cLRybhsvDio3kBX/IB3xj/',
    hashedPassword: true,
    userName: 'bernhard'
  },
  root: {
    password: '$6$0bUrc6YvA/qw$h1Z3pzadaxmc/KgcHRSEcYoU1ShVNymoXBaRAQZJ4ozVhTbCvdAMbGQrQAAX7cC9cLRybhsvDio3kBX/IB3xj/',
    hashedPassword: true,
    sshPublicKey: '{{_SECRET_ED25519_PUB_KEY}}'
  },
  software: {
    packages: ['openssh-server-config-rootlogin'],
    patterns: [
      'base'
    ],
    extraRepositories:
      if std.length(urls) > 0 then
        [
          {
            alias: 'TEST_' + std.toString(i),
            url: urls[i],
            allowUnsigned: true
          }
          for i in std.range(0, std.length(urls) -1)
        ]
      else
        [],
    onlyRequired: false
  },
  questions: {
    policy: 'auto',
    answers: [
      {
        answer: 'Trust',
        class: 'software.import_gpg'
      },
      {
        answer: 'Yes',
        class: 'load.retry'
      },
      {
        answer: 'Retry',
        class: 'software.medium_error'
      }
    ]
  },
  scripts: {
    post: [
      {
        name: 'setup_sshd',
        chroot: true,
        content: |||
          #!/usr/bin/env bash
          sshd_config_file="/etc/ssh/sshd_config.d/01-virt-test.conf"
          echo -e "TCPKeepAlive yes\nClientAliveInterval 60\nClientAliveCountMax 120" > $sshd_config_file
        |||
      },
      {
        name: 'Setup service for report_vm_ip_to_host.service on every VM reboot',
        chroot: true,
        content: |||
          #!/usr/bin/env bash
          SHELL_SCRIPT='/usr/local/bin/report_vm_ip_to_host.sh'
          SERVICE_FILE='/etc/systemd/system/report_vm_ip_to_host.service'
          
          # Quote the delimiter, so the script expands variables at run time, not at install time
          cat << 'EOF' > $SHELL_SCRIPT
          #!/usr/bin/env bash
          # Report IP address to test host using guest name
          # Try eth0 first (most common), then fallback to first available interface
          ip a | grep eth0 | grep -Po '(?<=inet )[\d.]+' > /root/{{GUEST}} || \
          ip -4 addr show | grep -E "inet.*scope global" | head -1 | grep -Po '(?<=inet )[\d.]+' > /root/{{GUEST}}
          logger "SLES16 Guest {{GUEST}} IP is written into file: $(cat /root/{{GUEST}} 2>/dev/null || echo 'FAILED')"
          # Diagnostics for bsc#1289491: write the curl/libssh state and the verbose
          # upload to the journal, to a local log and to the serial console.
          # The test host keeps the serial console in /tmp/{{GUEST}}-serial.log.
          {
            echo "=== {{GUEST}} $(date -Is) ==="
            rpm -q curl libcurl4 libssh4 libssh-config openssl openssl-3 libopenssl3 openssh-clients
            rpm -q --qf '%{NAME}-%{VERSION}-%{RELEASE} %{DISTRIBUTION} installed %{INSTALLTIME:date}\n' curl libcurl4 libssh4
            curl -V
            echo "id: $(id)"
            echo "HOME=${HOME:-<unset>}"
            echo "ssh-keygen: $(command -v ssh-keygen || echo '<missing>')"
            ls -la /root/.ssh
            ls /etc/zypp/repos.d
            # bsc#1289491: work around curl/libssh loading an empty key path when
            # no client key exists, as guest_15.xml.ep does for SLE 15 guests.
            case "{{GUEST}}" in
              sles16sp1*)
                echo "Apply bsc#1289491 workaround"
                export HOME=/root
                mkdir -p -m 700 /root/.ssh
                if [ ! -e /root/.ssh/id_rsa ]; then
                  ssh-keygen -q -t rsa -b 3072 -N '' -f /root/.ssh/id_rsa </dev/null || echo "ssh-keygen failed: $?"
                fi
                echo "HOME=$HOME"
                ls -la /root/.ssh
                ;;
            esac
            curl -v -k -u root:{{PASS}} -T /root/{{GUEST}} sftp://{{SUT_IP}}/tmp/guests_ip/ --ftp-create-dirs
            echo "curl exit code: $?"
          } 2>&1 | sed -u 's/^/[report_vm_ip_to_host] /' | tee -a /var/log/report_vm_ip_to_host.log /dev/ttyS0
          exit 0
          EOF
          
          chmod a+x $SHELL_SCRIPT
          
          cat << EOF > $SERVICE_FILE
          [Unit]
          Description=Report vm ip to host After Every Reboot
          After=network-online.target
          
          [Service]
          Type=oneshot
          ExecStart=$SHELL_SCRIPT
          RemainAfterExit=true
          User=root
          
          [Install]
          WantedBy=multi-user.target
          EOF
          
          systemctl enable report_vm_ip_to_host.service
        |||
      }
    ]
  }
}
