package filesystem

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"honeypot/internal/config"
)

type FakeFS struct {
	rootPath string
	config   *config.FilesystemConfig
}

type FileInfo struct {
	Name    string
	Size    int64
	Mode    os.FileMode
	ModTime time.Time
	IsDir   bool
	Content string
}

func NewFakeFS(cfg *config.FilesystemConfig) (*FakeFS, error) {
	fs := &FakeFS{
		rootPath: cfg.RootPath,
		config:   cfg,
	}

	if err := fs.initialize(); err != nil {
		return nil, fmt.Errorf("failed to initialize fake filesystem: %v", err)
	}

	return fs, nil
}

func (fs *FakeFS) initialize() error {
	// Remove existing fake filesystem to avoid conflicts
	if err := os.RemoveAll(fs.rootPath); err != nil {
		// Ignore error if directory doesn't exist
	}

	// Create root directory
	if err := os.MkdirAll(fs.rootPath, 0755); err != nil {
		return err
	}

	if fs.config.CreateCommonDirs {
		// Create common Linux directories
		dirs := []string{
			"bin", "sbin", "usr", "etc", "var", "tmp", "home", "root",
			"proc", "sys", "dev", "mnt", "opt", "lib", "lib64",
			"usr/bin", "usr/sbin", "usr/lib", "usr/local",
			"var/log", "var/tmp", "var/spool", "var/cache",
			"home/user", "home/admin", "home/guest",
			"root/.ssh",
		}

		for _, dir := range dirs {
			path := filepath.Join(fs.rootPath, dir)
			if err := os.MkdirAll(path, 0755); err != nil {
				return err
			}
		}

		// Create fake files
		if err := fs.createFakeFiles(); err != nil {
			return err
		}
	}

	return nil
}

func (fs *FakeFS) createFakeFiles() error {
	files := map[string]string{
		"etc/passwd": `root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
bin:x:2:2:bin:/bin:/usr/sbin/nologin
sys:x:3:3:sys:/dev:/usr/sbin/nologin
sync:x:4:65534:sync:/bin:/bin/sync
games:x:5:60:games:/usr/games:/usr/sbin/nologin
man:x:6:12:man:/var/cache/man:/usr/sbin/nologin
lp:x:7:7:lp:/var/spool/lpd:/usr/sbin/nologin
mail:x:8:8:mail:/var/mail:/usr/sbin/nologin
news:x:9:9:news:/var/spool/news:/usr/sbin/nologin
uucp:x:10:10:uucp:/var/spool/uucp:/usr/sbin/nologin
proxy:x:13:13:proxy:/bin:/usr/sbin/nologin
www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin
backup:x:34:34:backup:/var/backups:/usr/sbin/nologin
list:x:38:38:Mailing List Manager:/var/list:/usr/sbin/nologin
irc:x:39:39:ircd:/var/run/ircd:/usr/sbin/nologin
gnats:x:41:41:Gnats Bug-Reporting System (admin):/var/lib/gnats:/usr/sbin/nologin
nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin
_apt:x:100:65534::/nonexistent:/usr/sbin/nologin
user:x:1000:1000:User,,,:/home/user:/bin/bash
admin:x:1001:1001:Admin,,,:/home/admin:/bin/bash
guest:x:1002:1002:Guest,,,:/home/guest:/bin/bash`,

		"etc/shadow": `root:$6$rounds=4096$salt$hash:19000:0:99999:7:::
daemon:*:19000:0:99999:7:::
bin:*:19000:0:99999:7:::
sys:*:19000:0:99999:7:::
sync:*:19000:0:99999:7:::
games:*:19000:0:99999:7:::
man:*:19000:0:99999:7:::
lp:*:19000:0:99999:7:::
mail:*:19000:0:99999:7:::
news:*:19000:0:99999:7:::
uucp:*:19000:0:99999:7:::
proxy:*:19000:0:99999:7:::
www-data:*:19000:0:99999:7:::
backup:*:19000:0:99999:7:::
list:*:19000:0:99999:7:::
irc:*:19000:0:99999:7:::
gnats:*:19000:0:99999:7:::
nobody:*:19000:0:99999:7:::
_apt:*:19000:0:99999:7:::
user:$6$rounds=4096$salt$hash:19000:0:99999:7:::
admin:$6$rounds=4096$salt$hash:19000:0:99999:7:::
guest:$6$rounds=4096$salt$hash:19000:0:99999:7:::`,

		"etc/hosts": `127.0.0.1	localhost
127.0.1.1	ubuntu-server
::1		localhost ip6-localhost ip6-loopback
ff02::1		ip6-allnodes
ff02::2		ip6-allrouters`,

		"etc/hostname": "ubuntu-server",

		"proc/version": "Linux version 5.4.0-74-generic (buildd@lcy01-amd64-023) (gcc version 9.3.0 (Ubuntu 9.3.0-17ubuntu1~20.04)) #83-Ubuntu SMP Sat May 8 02:35:39 UTC 2021",

		"proc/cpuinfo": `processor	: 0
vendor_id	: GenuineIntel
cpu family	: 6
model		: 142
model name	: Intel(R) Core(TM) i7-8550U CPU @ 1.80GHz
stepping	: 10
microcode	: 0xea
cpu MHz		: 2000.000
cache size	: 8192 KB
physical id	: 0
siblings	: 1
core id		: 0
cpu cores	: 1
apicid		: 0
initial apicid	: 0
fpu		: yes
fpu_exception	: yes
cpuid level	: 22
wp		: yes
flags		: fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat pse36 clflush mmx fxsr sse sse2 ss ht syscall nx pdpe1gb rdtscp lm constant_tsc arch_perfmon nopl xtopology tsc_reliable nonstop_tsc cpuid aperfmperf tsc_known_freq pni pclmulqdq dtes64 monitor ds_cpl vmx est tm2 ssse3 sse4_1 sse4_2 x2apic movbe popcnt tsc_deadline_timer aes xsave avx f16c rdrand lahf_lm abm 3dnowprefetch cpuid_fault epb invpcid_single pti tpr_shadow vnmi flexpriority ept vpid ept_ad fsgsbase tsc_adjust bmi1 avx2 smep bmi2 erms invpcid mpx rdseed adx smap clflushopt intel_pt xsaveopt xsavec xgetbv1 xsaves dtherm ida arat pln pts hwp hwp_notify hwp_act_window hwp_epp`,

		"proc/meminfo": `MemTotal:        8192000 kB
MemFree:         6144000 kB
MemAvailable:    7168000 kB
Buffers:           102400 kB
Cached:           819200 kB
SwapCached:            0 kB
Active:          1536000 kB
Inactive:         512000 kB
Active(anon):     256000 kB
Inactive(anon):   128000 kB
Active(file):    1280000 kB
Inactive(file):   384000 kB
Unevictable:           0 kB
Mlocked:               0 kB
SwapTotal:       2097152 kB
SwapFree:        2097152 kB
Dirty:                 0 kB
Writeback:             0 kB
AnonPages:        256000 kB
Mapped:           128000 kB
Shmem:             64000 kB
KReclaimable:      51200 kB
Slab:             128000 kB
SReclaimable:      51200 kB
SUnreclaim:        76800 kB
KernelStack:        4096 kB
PageTables:        10240 kB
NFS_Unstable:          0 kB
Bounce:                0 kB
WritebackTmp:          0 kB
CommitLimit:     6193152 kB
Committed_AS:     512000 kB
VmallocTotal:   34359738367 kB
VmallocUsed:           0 kB
VmallocChunk:          0 kB
Percpu:              512 kB
HardwareCorrupted:     0 kB
AnonHugePages:         0 kB
ShmemHugePages:        0 kB
ShmemPmdMapped:        0 kB
FileHugePages:         0 kB
FilePmdMapped:          0 kB
CmaTotal:              0 kB
CmaFree:               0 kB
HugePages_Total:       0
HugePages_Free:        0
HugePages_Rsvd:        0
HugePages_Surp:        0
Hugepagesize:       2048 kB
Hugetlb:               0 kB
DirectMap4k:      102400 kB
DirectMap2M:     8388608 kB
DirectMap1G:           0 kB`,

		"var/log/auth.log": `Jan  1 00:00:01 ubuntu-server systemd[1]: Started Session 1 of user root.
Jan  1 00:00:01 ubuntu-server systemd[1]: Starting Session 1 of user root.
Jan  1 00:00:01 ubuntu-server systemd[1]: Created slice user-0.slice.
Jan  1 00:00:01 ubuntu-server systemd[1]: Starting User Manager for UID 0...
Jan  1 00:00:01 ubuntu-server systemd[1]: Started User Manager for UID 0.
Jan  1 00:00:01 ubuntu-server systemd[1]: Started Session 2 of user root.
Jan  1 00:00:01 ubuntu-server systemd[1]: Starting Session 2 of user root.`,

		"home/user/.bashrc": `# ~/.bashrc: executed by bash(1) for non-login shells.

# If not running interactively, don't do anything
case $- in
    *i*) ;;
      *) return;;
esac

# don't put duplicate lines or lines starting with space in the history.
HISTCONTROL=ignoreboth

# append to the history file, don't overwrite it
shopt -s histappend

# for setting history length see HISTSIZE and HISTFILESIZE in bash(1)
HISTSIZE=1000
HISTFILESIZE=2000

# check the window size after each command and, if necessary,
# update the values of LINES and COLUMNS.
shopt -s checkwinsize

# make less more friendly for non-text input files, see lesspipe(1)
[ -x /usr/bin/lesspipe ] && eval "$(SHELL=/bin/sh lesspipe)"

# set variable identifying the chroot you work in (used in the prompt below)
if [ -z "${debian_chroot:-}" ] && [ -r /etc/debian_chroot ]; then
    debian_chroot=$(cat /etc/debian_chroot)
fi

# set a fancy prompt (non-color, unless we know we "want" color)
case "$TERM" in
    xterm-color|*-256color) color_prompt=yes;;
esac

# uncomment for a colored prompt, if the terminal has the capability; turned
# off by default to not distract the user: the focus in a terminal window
# should be on the output of commands, not on the prompt
#force_color_prompt=yes

if [ -n "$force_color_prompt" ]; then
    if [ -x /usr/bin/tput ] && tput setaf 1 >&/dev/null; then
	# We have color support; assume it's compliant with Ecma-48
	# (ISO/IEC-6429). (Lack of such support is extremely rare, and such
	# a case would tend to support setf rather than setaf.)
	color_prompt=yes
    else
	color_prompt=
    fi
fi

if [ "$color_prompt" = yes ]; then
    PS1='${debian_chroot:+($debian_chroot)}\[\033[01;32m\]\u@\h\[\033[00m\]:\[\033[01;34m\]\w\[\033[00m\]\$ '
else
    PS1='${debian_chroot:+($debian_chroot)}\u@\h:\w\$ '
fi
unset color_prompt force_color_prompt

# If this is an xterm set the title to user@host:dir
case "$TERM" in
xterm*|rxvt*)
    PS1="\[\e]0;${debian_chroot:+($debian_chroot)}\u@\h: \w\a\]$PS1"
    ;;
*)
    ;;
esac

# enable color support of ls and also add handy aliases
if [ -x /usr/bin/dircolors ]; then
    test -r ~/.dircolors && eval "$(dircolors -b ~/.dircolors)" || eval "$(dircolors -b)"
    alias ls='ls --color=auto'
    #alias dir='dir --color=auto'
    #alias vdir='vdir --color=auto'

    alias grep='grep --color=auto'
    alias fgrep='fgrep --color=auto'
    alias egrep='egrep --color=auto'
fi

# colored GCC warnings and errors
#export GCC_COLORS='error=01;31:warning=01;35:note=01;36:caret=01;32:locus=01:quote=01'

# some more ls aliases
alias ll='ls -alF'
alias la='ls -A'
alias l='ls -CF'

# Add an "alert" alias for long running commands.  Use like so:
#   sleep 10; alert
alias alert='notify-send --urgency=low -i "$([ $? = 0 ] && echo terminal || echo error)" "$(history|tail -n1|sed -e '\''s/^\s*[0-9]\+\s*//;s/[;&|]\s*alert$//'\'')"'

# Alias definitions.
# You may want to put all your additions into a separate file like
# ~/.bash_aliases, instead of adding them here directly.
# See /usr/share/doc/bash-doc/examples in the bash-doc package.

if [ -f ~/.bash_aliases ]; then
    . ~/.bash_aliases
fi

# enable programmable completion features (you don't need to enable
# this, if it's already enabled in /etc/bash.bashrc and /etc/profile
# sources /etc/bash.bashrc).
if ! shopt -oq posix; then
  if [ -f /usr/share/bash-completion/bash_completion ]; then
    . /usr/share/bash-completion/bash_completion
  elif [ -f /etc/bash_completion ]; then
    . /etc/bash_completion
  fi
fi`,

		"root/.bashrc": `# ~/.bashrc: executed by bash(1) for non-login shells.

# If not running interactively, don't do anything
case $- in
    *i*) ;;
      *) return;;
esac

# don't put duplicate lines or lines starting with space in the history.
HISTCONTROL=ignoreboth

# append to the history file, don't overwrite it
shopt -s histappend

# for setting history length see HISTSIZE and HISTFILESIZE in bash(1)
HISTSIZE=1000
HISTFILESIZE=2000

# check the window size after each command and, if necessary,
# update the values of LINES and COLUMNS.
shopt -s checkwinsize

# make less more friendly for non-text input files, see lesspipe(1)
[ -x /usr/bin/lesspipe ] && eval "$(SHELL=/bin/sh lesspipe)"

# set variable identifying the chroot you work in (used in the prompt below)
if [ -z "${debian_chroot:-}" ] && [ -r /etc/debian_chroot ]; then
    debian_chroot=$(cat /etc/debian_chroot)
fi

# set a fancy prompt (non-color, unless we know we "want" color)
case "$TERM" in
    xterm-color|*-256color) color_prompt=yes;;
esac

# uncomment for a colored prompt, if the terminal has the capability; turned
# off by default to not distract the user: the focus in a terminal window
# should be on the output of commands, not on the prompt
#force_color_prompt=yes

if [ -n "$force_color_prompt" ]; then
    if [ -x /usr/bin/tput ] && tput setaf 1 >&/dev/null; then
	# We have color support; assume it's compliant with Ecma-48
	# (ISO/IEC-6429). (Lack of such support is extremely rare, and such
	# a case would tend to support setf rather than setaf.)
	color_prompt=yes
    else
	color_prompt=
    fi
fi

if [ "$color_prompt" = yes ]; then
    PS1='${debian_chroot:+($debian_chroot)}\[\033[01;32m\]\u@\h\[\033[00m\]:\[\033[01;34m\]\w\[\033[00m\]\$ '
else
    PS1='${debian_chroot:+($debian_chroot)}\u@\h:\w\$ '
fi
unset color_prompt force_color_prompt

# If this is an xterm set the title to user@host:dir
case "$TERM" in
xterm*|rxvt*)
    PS1="\[\e]0;${debian_chroot:+($debian_chroot)}\u@\h: \w\a\]$PS1"
    ;;
*)
    ;;
esac

# enable color support of ls and also add handy aliases
if [ -x /usr/bin/dircolors ]; then
    test -r ~/.dircolors && eval "$(dircolors -b ~/.dircolors)" || eval "$(dircolors -b)"
    alias ls='ls --color=auto'
    #alias dir='dir --color=auto'
    #alias vdir='vdir --color=auto'

    alias grep='grep --color=auto'
    alias fgrep='fgrep --color=auto'
    alias egrep='egrep --color=auto'
fi

# colored GCC warnings and errors
#export GCC_COLORS='error=01;31:warning=01;35:note=01;36:caret=01;32:locus=01:quote=01'

# some more ls aliases
alias ll='ls -alF'
alias la='ls -A'
alias l='ls -CF'

# Add an "alert" alias for long running commands.  Use like so:
#   sleep 10; alert
alias alert='notify-send --urgency=low -i "$([ $? = 0 ] && echo terminal || echo error)" "$(history|tail -n1|sed -e '\''s/^\s*[0-9]\+\s*//;s/[;&|]\s*alert$//'\'')"'

# Alias definitions.
# You may want to put all your additions into a separate file like
# ~/.bash_aliases, instead of adding them here directly.
# See /usr/share/doc/bash-doc/examples in the bash-doc package.

if [ -f ~/.bash_aliases ]; then
    . ~/.bash_aliases
fi

# enable programmable completion features (you don't need to enable
# this, if it's already enabled in /etc/bash.bashrc and /etc/profile
# sources /etc/bash.bashrc).
if ! shopt -oq posix; then
  if [ -f /usr/share/bash-completion/bash_completion ]; then
    . /usr/share/bash-completion/bash_completion
  elif [ -f /etc/bash_completion ]; then
    . /etc/bash_completion
  fi
fi`,

		"root/.ssh/authorized_keys": `ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQC7vbqajDhA...`,
		"root/secret.txt":           `This is a secret file that should not be accessed by unauthorized users.`,
		"root/backup.sh": `#!/bin/bash
# Backup script
echo "Starting backup..."
tar -czf backup.tar.gz /home/
echo "Backup completed."`,
	}

	for filePath, content := range files {
		fullPath := filepath.Join(fs.rootPath, filePath)
		if err := os.MkdirAll(filepath.Dir(fullPath), 0755); err != nil {
			return err
		}
		if err := os.WriteFile(fullPath, []byte(content), 0644); err != nil {
			return err
		}
	}

	return nil
}

func (fs *FakeFS) GetRealPath(virtualPath string) string {
	// Clean and normalize the path
	cleanPath := filepath.Clean(virtualPath)
	if !filepath.IsAbs(cleanPath) {
		cleanPath = filepath.Join("/", cleanPath)
	}

	// Remove leading slash and join with root
	relativePath := strings.TrimPrefix(cleanPath, "/")
	return filepath.Join(fs.rootPath, relativePath)
}

func (fs *FakeFS) Exists(path string) bool {
	realPath := fs.GetRealPath(path)
	_, err := os.Stat(realPath)
	return err == nil
}

func (fs *FakeFS) IsDir(path string) bool {
	realPath := fs.GetRealPath(path)
	info, err := os.Stat(realPath)
	return err == nil && info.IsDir()
}

func (fs *FakeFS) ReadDir(path string) ([]os.DirEntry, error) {
	realPath := fs.GetRealPath(path)
	return os.ReadDir(realPath)
}

func (fs *FakeFS) ReadFile(path string) ([]byte, error) {
	realPath := fs.GetRealPath(path)
	return os.ReadFile(realPath)
}

func (fs *FakeFS) WriteFile(path string, data []byte) error {
	realPath := fs.GetRealPath(path)

	// Ensure directory exists
	if err := os.MkdirAll(filepath.Dir(realPath), 0755); err != nil {
		return err
	}

	return os.WriteFile(realPath, data, 0644)
}

// WriteFileSafe writes a file with NO execution permissions (644 = rw-r--r--)
func (fs *FakeFS) WriteFileSafe(path string, data []byte) error {
	realPath := fs.GetRealPath(path)

	// Ensure directory exists
	if err := os.MkdirAll(filepath.Dir(realPath), 0755); err != nil {
		return err
	}

	// Write file with NO execution permissions (644 = rw-r--r--)
	return os.WriteFile(realPath, data, 0644)
}

func (fs *FakeFS) CreateDir(path string) error {
	realPath := fs.GetRealPath(path)
	return os.MkdirAll(realPath, 0755)
}

func (fs *FakeFS) Remove(path string) error {
	realPath := fs.GetRealPath(path)
	return os.RemoveAll(realPath)
}

func (fs *FakeFS) Stat(path string) (os.FileInfo, error) {
	realPath := fs.GetRealPath(path)
	return os.Stat(realPath)
}
