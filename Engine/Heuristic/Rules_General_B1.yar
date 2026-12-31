private rule Script_Text_Reasonable
{
    condition:
        filesize >= 20 and filesize < 20MB and uint16(0) != 0x5A4D
}

rule TrojanDownloader_JS_Nemucod
{
    meta:
        description = "Nemucod downloader with characteristic WinHTTP, environment and rundll32 execution workflow"
        author = "PYAS Security"
        date = "2026-09-21"
        scope = "JScript and Windows Script Host files; high-confidence family cluster"
        evidence = "compound condition requires WSH object construction plus at least two Nemucod-associated WinHTTP, architecture, environment-expansion or rundll32 workflow signals"
        attribution = "family label follows corpus taxonomy and the jointly observed execution workflow; no single marker is sufficient"
    strings:
        $host = "WScript" ascii wide nocase
        $create_1 = "CreateObject(" ascii wide nocase
        $create_2 = "ActiveXObject(" ascii wide nocase
        $family_1 = "WinHttp.WinHttpRequest.5.1" ascii wide nocase
        $family_2 = "WScript\x2EQuit" ascii wide nocase
        $family_3 = "PROCESSOR_ARCHITECTURE" ascii wide nocase
        $family_4 = "System32\\rundll32.exe" ascii wide nocase
        $family_5 = "SysWOW64\\rundll32.exe" ascii wide nocase
        $family_6 = "ExpandEnvironmentStrings" ascii wide nocase
        $network_1 = "http://" ascii wide nocase
        $network_2 = "https://" ascii wide nocase
        $network_3 = ".Send(" ascii wide nocase
    condition:
        Script_Text_Reasonable and $host and 1 of ($create_*) and
        $family_1 and $family_2 and 1 of ($family_3, $family_4, $family_5, $family_6) and
        1 of ($network_*)
}

rule Trojan_JS_FragmentedWSH
{
    meta:
        description = "Fragmented Windows Script Host loader reconstructing network, stream and execution objects"
        author = "PYAS Security"
        date = "2026-09-21"
        scope = "JScript and Windows Script Host files; cross-family capability cluster"
        evidence = "compound condition requires fragmented object vocabulary, reconstruction logic and execution syntax"
        attribution = "generic fragmented-loader capability; deliberately not attributed to Nemucod without its stronger workflow signals"
    strings:
        $frag_1 = "WScrip" ascii wide
        $frag_2 = "reateO" ascii wide
        $frag_3 = "ADODB\x2E" ascii wide
        $frag_4 = "save\x54" ascii wide
        $frag_5 = "Resp" ascii wide
        $frag_6 = "XML" ascii wide
        $frag_7 = "HTTP" ascii wide
        $frag_8 = "\x25TE" ascii wide
        $build_1 = "new Array" ascii wide
        $build_2 = "fromCharCode" ascii wide
        $build_3 = "charCodeAt" ascii wide
        $indexed = /\[[0-9]{1,4}\][ \t]*=[ \t]*['\"][^'\"]{1,12}['\"]/
        $exec_1 = ".Run(" ascii wide
        $exec_2 = "ShellExecute" ascii wide
        $exec_3 = "WScript" ascii wide
    condition:
        Script_Text_Reasonable and
        ((6 of ($frag_*) and 1 of ($build_*) and 1 of ($exec_*)) or
         (#indexed >= 80 and 4 of ($frag_*) and 1 of ($build_*))) and
        not TrojanDownloader_JS_Nemucod
}

rule TrojanDownloader_JS_WSHLoader
{
    meta:
        description = "Windows Script Host downloader that retrieves, writes and executes a payload"
        author = "PYAS Security"
        date = "2026-09-21"
        scope = "JScript and JavaScript files executed by Windows Script Host"
        evidence = "compound condition requires WSH object creation, HTTP client, ADODB stream persistence, response-body access and process execution"
        attribution = "capability cluster; not a verified malware-family attribution"
    strings:
        $host_1 = "WScript\x2EShell" ascii wide nocase
        $host_2 = "Shell.Application" ascii wide nocase
        $create = "ActiveXObject" ascii wide nocase
        $net_1 = "MSXML2.XMLHTTP" ascii wide nocase
        $net_2 = "Microsoft.XMLHTTP" ascii wide nocase
        $net_3 = "WinHttp.WinHttpRequest" ascii wide nocase
        $stream = "ADODB\x2EStream" ascii wide nocase
        $save = "SaveToFile" ascii wide nocase
        $body = "responseBody" ascii wide nocase
        $exec_1 = ".Run(" ascii wide nocase
        $exec_2 = "ShellExecute" ascii wide nocase
    condition:
        Script_Text_Reasonable and $create and 1 of ($host_*) and 1 of ($net_*) and
        $stream and $save and $body and 1 of ($exec_*)
}

rule Trojan_Script_WSHDownloader
{
    meta:
        description = "WSH script downloader that retrieves, persists and launches an external payload"
        author = "PYAS Security"
        date = "2026-09-21"
        scope = "VBScript, JScript, VBE-decoded text and mixed WSF script files"
        evidence = "compound condition requires VB CreateObject syntax, WSH execution, HTTP retrieval, binary stream writing and payload launch"
        attribution = "capability cluster; not a verified malware-family attribution"
    strings:
        $vbs_1 = "CreateObject(" ascii wide nocase
        $vbs_2 = "On\x20Error Resume Next" ascii wide nocase
        $host = "WScript\x2EShell" ascii wide nocase
        $net_1 = "MSXML2.XMLHTTP" ascii wide nocase
        $net_2 = "Microsoft.XMLHTTP" ascii wide nocase
        $net_3 = "WinHttp.WinHttpRequest" ascii wide nocase
        $stream = "ADODB\x2EStream" ascii wide nocase
        $save = "SaveToFile" ascii wide nocase
        $body = "responseBody" ascii wide nocase
        $exec_1 = ".Run " ascii wide nocase
        $exec_2 = ".Run(" ascii wide nocase
        $exec_3 = "ShellExecute" ascii wide nocase
    condition:
        Script_Text_Reasonable and all of ($vbs_*) and $host and 1 of ($net_*) and
        $stream and $save and $body and 1 of ($exec_*)
}

rule TrojanDownloader_PS_WebClient
{
    meta:
        description = "PowerShell downloader with payload retrieval, local staging and concealed or bypassed execution"
        author = "PYAS Security"
        date = "2026-09-21"
        scope = "PowerShell and command scripts containing PowerShell payloads"
        evidence = "compound condition requires network client, download method, execution primitive, remote URI, staging path and concealment or policy bypass"
        attribution = "capability cluster; not a verified malware-family attribution"
    strings:
        $client_1 = "System\x2ENet\x2EWebClient" ascii wide nocase
        $client_2 = "New-Object Net\x2EWebClient" ascii wide nocase
        $client_3 = "Invoke\x2DWebRequest" ascii wide nocase
        $download_1 = "DownloadString" ascii wide nocase
        $download_2 = "DownloadFile" ascii wide nocase
        $download_3 = "DownloadData" ascii wide nocase
        $exec_1 = "Invoke\x2DExpression" ascii wide nocase
        $exec_2 = "Start-Process" ascii wide nocase
        $exec_3 = "IEX(" ascii wide nocase
        $stage_1 = "$env:TEMP" ascii wide nocase
        $stage_2 = "\\Users\\Public\\" ascii wide nocase
        $stage_3 = "GetTempPath" ascii wide nocase
        $stealth_1 = "WindowStyle\x20Hidden" ascii wide nocase
        $stealth_2 = "ExecutionPolicy Bypass" ascii wide nocase
        $stealth_3 = "-NoProfile" ascii wide nocase
        $uri_1 = "http://" ascii wide nocase
        $uri_2 = "https://" ascii wide nocase
    condition:
        Script_Text_Reasonable and 1 of ($client_*) and 1 of ($download_*) and
        1 of ($exec_*) and 1 of ($stage_*) and 1 of ($stealth_*) and 1 of ($uri_*)
}

rule Trojan_PS_MemoryLoader
{
    meta:
        description = "PowerShell in-memory loader combining encoded data, transformation and managed assembly invocation"
        author = "PYAS Security"
        date = "2026-09-21"
        scope = "PowerShell and embedded PowerShell script content"
        evidence = "compound condition requires Base64 decoding, assembly loading, decompression or decryption, dynamic invocation and stealth"
        attribution = "capability cluster; not a verified malware-family attribution"
    strings:
        $decode = "FromBase64String" ascii wide nocase
        $load_1 = "Reflection.Assembly]::Load" ascii wide nocase
        $load_2 = "Reflection.Assembly::Load" ascii wide nocase
        $transform_1 = "GZipStream" ascii wide nocase
        $transform_2 = "DeflateStream" ascii wide nocase
        $transform_3 = "CreateDecryptor" ascii wide nocase
        $invoke_1 = "EntryPoint\x2EInvoke" ascii wide nocase
        $invoke_2 = /Invoke\x2DExpression([ \t\r\n($@'"\x60{;|}]|$)/ ascii wide nocase
        // Driver command-line patterns can contain the same tokens across separate rules.
        $glob = /\*[ \t\r\n]*Invoke-Expression[ \t\r\n]+\*/ ascii wide nocase
        $stealth_1 = "WindowStyle\x20Hidden" ascii wide nocase
        $stealth_2 = "ExecutionPolicy Bypass" ascii wide nocase
        $stealth_3 = "CreateNoWindow" ascii wide nocase
        $literal_entry = /EntryPoint\x2eInvoke['"]/ ascii wide nocase
        $literal_eval = /Invoke\x2dExpression([ \t]+\$[a-zA-Z0-9_]+|\(\$[a-zA-Z0-9_]+\))?['"]/ ascii wide nocase
    condition:
        Script_Text_Reasonable and $decode and 1 of ($load_*) and 1 of ($transform_*) and
        (#invoke_1 > #literal_entry or #invoke_2 > #glob + #literal_eval) and 1 of ($stealth_*)
}

rule Trojan_PS_AmsiBypass
{
    meta:
        description = "PowerShell reflection-based AMSI state tampering followed by dynamic payload execution"
        author = "PYAS Security"
        date = "2026-09-21"
        scope = "PowerShell and command scripts containing PowerShell code"
        evidence = "compound condition requires AMSI identifiers, non-public static reflection, field mutation and a decode or execution primitive"
        attribution = "capability cluster; not a verified malware-family attribution"
    strings:
        $amsi_1 = "AmsiUtils" ascii wide nocase
        $amsi_2 = "amsiInitFailed" ascii wide nocase
        $amsi_3 = "amsiContext" ascii wide nocase
        $reflect_1 = "NonPublic,Static" ascii wide nocase
        $reflect_2 = "GetField\x28" ascii wide nocase
        $mutate_1 = "SetValue(" ascii wide nocase
        $mutate_2 = "Marshal.Copy" ascii wide nocase
        $exec_1 = "Invoke\x2DExpression" ascii wide nocase
        $exec_2 = "FromBase64String" ascii wide nocase
        $exec_3 = "DownloadString" ascii wide nocase
    condition:
        Script_Text_Reasonable and 2 of ($amsi_*) and all of ($reflect_*) and
        1 of ($mutate_*) and 1 of ($exec_*)
}

rule Trojan_BAT_CommandObfuscator
{
    meta:
        description = "Batch command reconstruction through large single-character variable dictionaries and delayed expansion"
        author = "PYAS Security"
        date = "2026-09-21"
        scope = "batch-compatible text, including mislabeled script-extension content"
        evidence = "structural condition requires many one-character definitions and expansions plus delayed, CALL-based or substring reconstruction and an execution anchor"
        attribution = "generic obfuscation capability; not a verified malware-family attribution"
    strings:
        $set_char = /[\r\n][ \t]*@?set[ \t]+[a-zA-Z0-9_]{6,}=[!-~][\r\n]/
        $expand = /%[a-zA-Z0-9_]{6,}%/
        $substring = /%[a-zA-Z0-9_]{2,}:~[-0-9]+,[-0-9]+%/
        $rebuild_1 = "EnableDelayedExpansion" ascii wide nocase
        $rebuild_2 = "call set" ascii wide nocase
        $rebuild_3 = "call %" ascii wide nocase
        $exec_1 = "powershell" ascii wide nocase
        $exec_2 = "cmd /c" ascii wide nocase
        $exec_3 = "mshta" ascii wide nocase
        $exec_4 = "wscript" ascii wide nocase
        $exec_5 = "cscript" ascii wide nocase
        $exec_6 = "rundll32" ascii wide nocase
    condition:
        Script_Text_Reasonable and #set_char >= 15 and #expand >= 20 and
        ($substring or 1 of ($rebuild_*)) and 1 of ($exec_*)
}

rule Trojan_BAT_LOLDownloader
{
    meta:
        description = "Batch downloader chaining a native transfer utility to staged payload execution"
        author = "PYAS Security"
        date = "2026-09-21"
        scope = "Windows batch, command and embedded command-line scripts"
        evidence = "compound condition requires native transfer, remote URI, writable staging, execution and cleanup or concealment"
        attribution = "capability cluster; not a verified malware-family attribution"
    strings:
        $fetch_1 = "certutil" ascii wide nocase
        $fetch_2 = "bitsadmin" ascii wide nocase
        $fetch_3 = "curl.exe" ascii wide nocase
        $fetch_4 = "Invoke\x2DWebRequest" ascii wide nocase
        $uri_1 = "http://" ascii wide nocase
        $uri_2 = "https://" ascii wide nocase
        $stage_1 = "\x25TEMP%" ascii wide nocase
        $stage_2 = "%APPDATA%" ascii wide nocase
        $stage_3 = "\\Users\\Public\\" ascii wide nocase
        $exec_1 = "start " ascii wide nocase
        $exec_2 = "cmd /c" ascii wide nocase
        $exec_3 = "powershell" ascii wide nocase
        $exec_4 = "rundll32" ascii wide nocase
        $cleanup_1 = "\x20del " ascii wide nocase
        $cleanup_2 = "attrib \x2Bh" ascii wide nocase
        $cleanup_3 = "WindowStyle\x20Hidden" ascii wide nocase
        $operation5 = "\x42ypass" ascii wide nocase
        $operation1 = "\x2Durlcache" ascii wide nocase
        $operation2 = "\x2Ftransfer " ascii wide nocase
        $operation3 = "\x2Ddecode" ascii wide nocase
        $operation4 = "\x2DEncodedCommand " ascii wide nocase
    condition:
        Script_Text_Reasonable and 1 of ($fetch_*) and 1 of ($uri_*) and
        1 of ($stage_*) and 1 of ($exec_*) and 1 of ($cleanup_*) and
        (
            for any of ($fetch_*) : (
                for any i in (1..#) : (any of ($uri_*) in (@[i] - 4096..@[i] + 4096))
            ) or
            for any of ($fetch_*) : (
                for any i in (1..#) : (
                    any of ($exec_*) in (@[i] - 4096..@[i] + 4096) and
                    any of ($cleanup_*) in (@[i] - 4096..@[i] + 4096)
                )
            )
        )
        and ($cleanup_2 or $cleanup_3 or $exec_4 or
             ($fetch_1 and ($operation1 or $operation3)) or ($fetch_2 and $operation2) or
             (($fetch_3 or $fetch_4) and ($exec_2 or $operation4 or $operation5)))
}

rule Trojan_Linux_MultiArch
{
    meta:
        description = "Linux multi-architecture malware deployment with redundant fetch, execution and cleanup chains"
        author = "PYAS Security"
        date = "2026-09-21"
        scope = "POSIX shell scripts and mislabeled batch-extension shell content"
        evidence = "compound condition requires redundant download tools, executable permissions, multiple CPU labels and repeated remote references"
        attribution = "botnet deployment capability cluster; not a verified malware-family attribution"
    strings:
        $fetch_1 = "wget " ascii nocase
        $fetch_2 = "curl " ascii nocase
        $fetch_3 = "busybox wget" ascii nocase
        $permission_1 = "chmod\x20777" ascii nocase
        $permission_2 = "chmod \x2Bx" ascii nocase
        $arch_1 = "x86_64" ascii nocase
        $arch_2 = "i686" ascii nocase
        $arch_3 = "mipsel" ascii nocase
        $arch_4 = "mips" ascii nocase
        $arch_5 = "armv4" ascii nocase
        $arch_6 = "armv7" ascii nocase
        $arch_7 = "powerpc" ascii nocase
        $arch_8 = "sparc" ascii nocase
        $arch_9 = "m68k" ascii nocase
        $uri_1 = "http://" ascii nocase
        $uri_2 = "https://" ascii nocase
        $cleanup_1 = ";rm " ascii nocase
        $cleanup_2 = "rm -f" ascii nocase
    condition:
        Script_Text_Reasonable and 2 of ($fetch_*) and 1 of ($permission_*) and
        4 of ($arch_*) and (#uri_1 + #uri_2 >= 4) and 1 of ($cleanup_*)
}

rule Trojan_Linux_ArchDeploy
{
    meta:
        description = "Linux shell deployment script downloading and directly executing a broad set of architecture-specific payload binaries"
        author = "PYAS Security"
        date = "2026-09-21"
        scope = "POSIX shell scripts; multi-architecture payload deployment"
        evidence = "compound condition requires remote transfer, executable permission assignment, direct local execution and at least five architecture-specific filename suffixes"
        attribution = "generic IoT multi-architecture deployment capability; not a verified malware-family attribution"
    strings:
        $fetch_1 = "wget " ascii nocase
        $fetch_2 = "curl " ascii nocase
        $fetch_3 = "busybox wget" ascii nocase
        $remote_1 = "http://" ascii nocase
        $remote_2 = "https://" ascii nocase
        $permission_1 = "chmod\x20777" ascii nocase
        $permission_2 = "chmod \x2Bx" ascii nocase
        $execute = /;[ \t]*\.\/[A-Za-z0-9_.-]{3,}/
        $arch_1 = ".arm" ascii nocase
        $arch_2 = ".arm5" ascii nocase
        $arch_3 = ".arm6" ascii nocase
        $arch_4 = ".arm7" ascii nocase
        $arch_5 = ".m68k" ascii nocase
        $arch_6 = ".mips" ascii nocase
        $arch_7 = ".mpsl" ascii nocase
        $arch_8 = ".ppc" ascii nocase
        $arch_9 = ".sh4" ascii nocase
        $arch_10 = ".x86" ascii nocase
    condition:
        Script_Text_Reasonable and 1 of ($fetch_*) and 1 of ($remote_*) and
        1 of ($permission_*) and $execute and 5 of ($arch_*)
}

rule TrojanDownloader_Linux_Stager
{
    meta:
        description = "Linux shell stager that downloads into a temporary location, grants execution and removes artifacts"
        author = "PYAS Security"
        date = "2026-09-21"
        scope = "POSIX shell scripts"
        evidence = "compound condition requires remote retrieval, temporary staging, permission change, direct execution and cleanup"
        attribution = "capability cluster; not a verified malware-family attribution"
    strings:
        $fetch_1 = "wget " ascii nocase
        $fetch_2 = "curl " ascii nocase
        $fetch_3 = "tftp " ascii nocase
        $stage_1 = "/tmp/" ascii
        $stage_2 = "/var/tmp/" ascii
        $stage_3 = "cd /tmp" ascii
        $perm_1 = "chmod \x2Bx" ascii nocase
        $perm_2 = "chmod\x20777" ascii nocase
        $exec_1 = "./" ascii
        $exec_2 = "sh " ascii nocase
        $cleanup_1 = "rm -f" ascii nocase
        $cleanup_2 = "rm -rf" ascii nocase
        $remote_1 = "http://" ascii nocase
        $remote_2 = "https://" ascii nocase
    condition:
        Script_Text_Reasonable and 1 of ($fetch_*) and 1 of ($stage_*) and
        1 of ($perm_*) and 1 of ($exec_*) and 1 of ($cleanup_*) and 1 of ($remote_*)
}

rule Backdoor_Linux_IRCBot
{
    meta:
        description = "Scripted IRC bot with protocol registration, command-channel handling and operating-system command execution"
        author = "PYAS Security"
        date = "2026-09-21"
        scope = "Perl, Python, PHP and shell-based IRC bots"
        evidence = "compound condition requires multiple IRC verbs, socket connectivity, channel messaging and an OS command primitive"
        attribution = "family cluster consistent with IRCBot behavior; not tied to a single implementation"
    strings:
        $irc_1 = "PRIV\x4DSG" ascii nocase
        $irc_2 = "PING :" ascii nocase
        $irc_3 = "PONG :" ascii nocase
        $irc_4 = "NICK " ascii nocase
        $irc_5 = "USER " ascii nocase
        $irc_6 = "JOIN " ascii nocase
        $net_1 = "socket(" ascii nocase
        $net_2 = "IO::Socket" ascii nocase
        $net_3 = "fsockopen" ascii nocase
        $cmd_1 = "system(" ascii nocase
        $cmd_2 = "exec(" ascii nocase
        $cmd_3 = "/bin/sh" ascii nocase
        $cmd_4 = "shell_exec" ascii nocase
    condition:
        Script_Text_Reasonable and 4 of ($irc_*) and 1 of ($net_*) and 1 of ($cmd_*) and $irc_1
}

rule Backdoor_PHP_WebShell
{
    meta:
        description = "PHP web shell accepting request-controlled commands through layered decoding or direct process execution"
        author = "PYAS Security"
        date = "2026-09-21"
        scope = "PHP and mixed server-side web files"
        evidence = "compound condition requires request input, decoding or dynamic evaluation, command execution and output handling"
        attribution = "web-shell capability cluster; not a verified malware-family attribution"
    strings:
        $php_tag = "<\x3Fphp" ascii nocase
        $input_1 = "$_POST" ascii nocase
        $input_2 = "$_REQUEST" ascii nocase
        $input_3 = "$_COOKIE" ascii nocase
        $indexed_1 = "$_POST[" ascii nocase
        $indexed_2 = "$_REQUEST[" ascii nocase
        $indexed_3 = "$_COOKIE[" ascii nocase
        $upload = "$_FILES[" ascii nocase
        $env_1 = "php_uname" ascii nocase
        $env_2 = "getcwd(" ascii nocase
        $env_3 = "get_current_user" ascii nocase
        $env_4 = "move_uploaded_file" ascii nocase
        $setup_1 = "set_time_limit(" ascii nocase
        $setup_2 = "ini_set(" ascii nocase
        $setup_3 = "error_reporting(" ascii nocase
        $decode_1 = "base64_decode" ascii nocase
        $decode_2 = "gzinflate" ascii nocase
        $decode_3 = "str_rot13" ascii nocase
        $dynamic_1 = "eval\x28" ascii nocase
        $dynamic_2 = "assert(" ascii nocase
        $exec_1 = "shell_exec(" ascii nocase
        $exec_2 = "passthru(" ascii nocase
        $exec_3 = "proc_open(" ascii nocase
        $exec_4 = "popen(" ascii nocase
        $exec_5 = "system(" ascii nocase
        $output_1 = "echo " ascii nocase
        $output_2 = "print " ascii nocase
    condition:
        Script_Text_Reasonable and $php_tag and 1 of ($input_*) and
        1 of ($indexed_*) and $upload and 2 of ($env_*) and 1 of ($setup_*) and
        ((1 of ($decode_*) and 1 of ($dynamic_*)) or 2 of ($exec_*)) and
        1 of ($exec_*) and 1 of ($output_*)
}

rule Backdoor_JSP_WebShell
{
    meta:
        description = "JSP web shell executing request-controlled operating-system commands and returning process output"
        author = "PYAS Security"
        date = "2026-09-21"
        scope = "JSP and Java server-side script files"
        evidence = "compound condition requires request parameter access, Java process creation, command execution and output-stream handling"
        attribution = "web-shell capability cluster; not a verified malware-family attribution"
    strings:
        $input_1 = "request.getParameter" ascii nocase
        $input_2 = "getParameter(" ascii nocase
        $exec_1 = "Runtime.getRuntime" ascii nocase
        $exec_2 = "ProcessBuilder" ascii nocase
        $command_1 = ".exec(" ascii nocase
        $command_2 = "cmd.exe" ascii nocase
        $command_3 = "/bin/sh" ascii nocase
        $output_1 = "get\x49nputStream" ascii nocase
        $output_2 = "get\x4FutputStream" ascii nocase
        $output_3 = "BufferedReader" ascii nocase
    condition:
        Script_Text_Reasonable and 1 of ($input_*) and 1 of ($exec_*) and
        1 of ($command_*) and 2 of ($output_*)
}

rule Backdoor_ASP_WebShell
{
    meta:
        description = "Classic ASP web shell invoking commands supplied through an HTTP request"
        author = "PYAS Security"
        date = "2026-09-21"
        scope = "ASP, HTML and mixed IIS server-side script files"
        evidence = "compound condition requires ASP request input, server COM creation, WSH command execution and response output"
        attribution = "web-shell capability cluster; not a verified malware-family attribution"
    strings:
        $input_1 = "Request.Form(" ascii nocase
        $input_2 = "Request(" ascii nocase
        $server = "Server.CreateObject" ascii nocase
        $shell = "WScript\x2EShell" ascii nocase
        $exec_1 = ".Exec(" ascii nocase
        $exec_2 = ".Run(" ascii nocase
        $cmd_1 = "cmd.exe" ascii nocase
        $cmd_2 = "cmd /c" ascii nocase
        $output_1 = "Response.Write" ascii nocase
        $output_2 = "StdOut.ReadAll" ascii nocase
    condition:
        Script_Text_Reasonable and 1 of ($input_*) and $server and $shell and
        1 of ($exec_*) and 1 of ($cmd_*) and all of ($output_*)
}

rule TrojanSpy_Python_BrowserStealer
{
    meta:
        description = "Python browser credential stealer combining database access, DPAPI decryption and external exfiltration"
        author = "PYAS Security"
        date = "2026-09-21"
        scope = "Python scripts and embedded Python source"
        evidence = "compound condition requires browser stores, SQLite, Windows credential decryption, secret fields and external reporting"
        attribution = "credential-stealer capability cluster; not a verified malware-family attribution"
    strings:
        $store_1 = "Login Data" ascii wide nocase
        $store_2 = "Local State" ascii wide nocase
        $store_3 = "Cookies" ascii wide nocase
        $db = "sqlite\x33" ascii wide nocase
        $crypto_1 = "win32crypt" ascii wide nocase
        $crypto_2 = "CryptUnprotectData" ascii wide nocase
        $secret_1 = "password_value" ascii wide nocase
        $secret_2 = "encrypted_value" ascii wide nocase
        $exfil_1 = "requests.post" ascii wide nocase
        $exfil_2 = "discord.com/api/webhooks" ascii wide nocase
        $exfil_3 = "api.telegram.org/bot" ascii wide nocase
        $exfil_4 = "sendDocument" ascii wide nocase
    condition:
        Script_Text_Reasonable and 2 of ($store_*) and $db and 1 of ($crypto_*) and
        1 of ($secret_*) and 1 of ($exfil_*)
}

rule TrojanSpy_Python_Keylogger
{
    meta:
        description = "Python keylogger that captures keyboard events and transmits or stores collected keystrokes"
        author = "PYAS Security"
        date = "2026-09-21"
        scope = "Python scripts and embedded Python source"
        evidence = "compound condition requires keyboard hooks, press and release callbacks, context capture and a reporting or storage sink"
        attribution = "keylogging capability cluster; not a verified malware-family attribution"
    strings:
        $hook_1 = "pynput" ascii nocase
        $hook_2 = "keyboard\x2EListener" ascii nocase
        $event_1 = "on_press" ascii nocase
        $event_2 = "on_release" ascii nocase
        $context_1 = "GetForegroundWindow" ascii nocase
        $context_2 = "clipboard" ascii nocase
        $sink_1 = "requests.post" ascii nocase
        $sink_2 = "smtplib" ascii nocase
        $sink_3 = "sendmail" ascii nocase
        $sink_4 = "open(" ascii nocase
    condition:
        Script_Text_Reasonable and all of ($hook_*) and all of ($event_*) and
        1 of ($context_*) and 1 of ($sink_*)
}

rule Backdoor_PS_ReverseShell
{
    meta:
        description = "PowerShell TCP reverse shell with bidirectional stream command execution"
        author = "PYAS Security"
        date = "2026-09-21"
        scope = "PowerShell and embedded PowerShell scripts"
        evidence = "compound condition requires TCP client, network stream, byte-buffer loop, shell execution and response writing"
        attribution = "reverse-shell capability cluster; not a verified malware-family attribution"
    strings:
        $net_1 = "System.Net.Sockets.TCPClient" ascii wide nocase
        $net_2 = "Net.Sockets.TCPClient" ascii wide nocase
        $stream = "GetStream\x28" ascii wide nocase
        $read_1 = ".Read(" ascii wide nocase
        $read_2 = "New-Object Byte[]" ascii wide nocase
        $shell_1 = "Invoke\x2DExpression" ascii wide nocase
        $shell_2 = "iex " ascii wide nocase
        $shell_3 = "cmd.exe /c" ascii wide nocase
        $write_1 = ".Write(" ascii wide nocase
        $write_2 = "ASCIIEncoding" ascii wide nocase
    condition:
        Script_Text_Reasonable and 1 of ($net_*) and $stream and all of ($read_*) and
        1 of ($shell_*) and all of ($write_*)
}

rule VirTool_PS_ShellcodeLoader
{
    meta:
        description = "PowerShell native-memory shellcode runner using dynamic API resolution and unmanaged execution"
        author = "PYAS Security"
        date = "2026-09-21"
        scope = "PowerShell and embedded PowerShell scripts"
        evidence = "compound condition requires allocation, memory copy, unmanaged execution, wait semantics, payload material and API resolution"
        attribution = "shellcode-loader capability cluster; may include Meterpreter and related frameworks"
    strings:
        $alloc_1 = "VirtualAlloc" ascii wide nocase
        $alloc_2 = "VirtualAllocEx" ascii wide nocase
        $copy_1 = "Marshal.Copy" ascii wide nocase
        $copy_2 = "WriteProcessMemory" ascii wide nocase
        $exec_1 = "CreateThread" ascii wide nocase
        $exec_2 = "GetDelegateForFunctionPointer" ascii wide nocase
        $exec_3 = "CreateRemoteThread" ascii wide nocase
        $wait_1 = "WaitForSingleObject" ascii wide nocase
        $wait_2 = "WaitForExit" ascii wide nocase
        $payload_1 = "FromBase64String" ascii wide nocase
        $payload_2 = "[Byte[]]" ascii wide nocase
        $resolve_1 = "Get\x50rocAddress" ascii wide nocase
        $resolve_2 = "GetModule\x48andle" ascii wide nocase
    condition:
        Script_Text_Reasonable and 1 of ($alloc_*) and 1 of ($copy_*) and
        1 of ($exec_*) and 1 of ($wait_*) and 1 of ($payload_*) and 1 of ($resolve_*)
}

rule TrojanSpy_Script_ClipBanker
{
    meta:
        description = "Clipboard cryptocurrency address replacement loop"
        author = "PYAS Security"
        date = "2026-09-21"
        scope = "PowerShell, Python and mixed scripts"
        evidence = "compound condition requires clipboard read and write, continuous polling, cryptocurrency terminology and replacement"
        attribution = "clip-banker capability cluster; not a verified malware-family attribution"
    strings:
        $read_1 = "Get-Clipboard" ascii wide nocase
        $read_2 = "clipboard_get" ascii wide nocase
        $read_3 = "paste(" ascii wide nocase
        $write_1 = "Set-Clipboard" ascii wide nocase
        $write_2 = "clipboard_set" ascii wide nocase
        $write_3 = "copy(" ascii wide nocase
        $loop_1 = "while ($true)" ascii wide nocase
        $loop_2 = "while True" ascii wide nocase
        $loop_3 = "Start-Sleep" ascii wide nocase
        $coin_1 = "bitcoin" ascii wide nocase
        $coin_2 = "ethereum" ascii wide nocase
        $coin_3 = "monero" ascii wide nocase
        $coin_4 = "wallet" ascii wide nocase
        $coin_5 = /\b(nano|xrb)_[13][13-9a-km-uw-z]{59}\b/ ascii wide
        $replace_1 = "Replace\x28" ascii wide nocase
        $replace_2 = "re.sub\x28" ascii wide nocase
    condition:
        Script_Text_Reasonable and 1 of ($read_*) and 1 of ($write_*) and
        1 of ($loop_*) and 1 of ($coin_*) and 1 of ($replace_*)
}

rule Exploit_RTF_Equation
{
    meta:
        description = "RTF embedded Equation Editor object carrying exploit-oriented object data"
        author = "PYAS Security"
        date = "2026-09-21"
        scope = "RTF documents exploiting Equation Editor vulnerabilities such as CVE-2017-11882 and related variants"
        evidence = "compound condition requires RTF structure, embedded object data, Equation identity and automatic update or a large hex-data run"
        attribution = "exploit technique cluster; exact CVE attribution depends on object payload details"
    strings:
        $rtf = "{\\rtf1" ascii nocase
        $object = "\\object" ascii nocase
        $objdata = "\\objdata" ascii nocase
        $class_1 = "Equation.3" ascii wide nocase
        $class_2 = "Equation.DSMT4" ascii wide nocase
        $class_3 = "EqnEdt32" ascii wide nocase
        $update_1 = "\\objupdate" ascii nocase
        $update_2 = "\\objautlink" ascii nocase
        $layout_1 = "\\objw" ascii nocase
        $layout_2 = "\\objh" ascii nocase
    condition:
        filesize < 10MB and $rtf and $object and $objdata and 1 of ($class_*) and
        (1 of ($update_*) or all of ($layout_*))
}

rule Exploit_RTF_OLELink
{
    meta:
        description = "RTF OLE link object referencing a remote resource for code or payload retrieval"
        author = "PYAS Security"
        date = "2026-09-21"
        scope = "RTF documents using OLE link exploitation, including CVE-2017-0199-style delivery"
        evidence = "compound condition requires RTF object data, OLE link identity, remote URI and automatic object update"
        attribution = "exploit technique cluster; exact CVE attribution depends on object payload details"
    strings:
        $rtf = "{\\rtf1" ascii nocase
        $objdata = "\\objdata" ascii nocase
        $class_1 = "OLE2Link" ascii wide nocase
        $class_2 = "Package" ascii wide nocase
        $remote_1 = "http://" ascii wide nocase
        $remote_2 = "https://" ascii wide nocase
        $update_1 = "\\objupdate" ascii nocase
        $update_2 = "\\objautlink" ascii nocase
    condition:
        filesize < 10MB and $rtf and $objdata and 1 of ($class_*) and
        1 of ($remote_*) and 1 of ($update_*)
}

rule Trojan_LNK_ScriptLauncher
{
    meta:
        description = "Windows shortcut launching an interpreter or LOLBin with remote, encoded or temporary payload material"
        author = "PYAS Security"
        date = "2026-09-21"
        scope = "Windows LNK files and shortcut-like binary content"
        evidence = "compound condition requires LNK header, interpreter or LOLBin, payload location or encoding and concealment or execution arguments"
        attribution = "shortcut-loader capability cluster; not a verified malware-family attribution"
    strings:
        $lnk_header = { 4C 00 00 00 01 14 02 00 00 00 00 00 C0 00 00 00 00 00 00 46 }
        $host_1 = "powershell" ascii wide nocase
        $host_2 = "cmd.exe" ascii wide nocase
        $host_3 = "mshta" ascii wide nocase
        $host_4 = "rundll32" ascii wide nocase
        $host_5 = "wscript" ascii wide nocase
        $payload_1 = "http://" ascii wide nocase
        $payload_2 = "https://" ascii wide nocase
        $payload_3 = "\x25TEMP%" ascii wide nocase
        $payload_4 = "%APPDATA%" ascii wide nocase
        $payload_5 = "EncodedCommand" ascii wide nocase
        $arg_1 = "WindowStyle\x20Hidden" ascii wide nocase
        $arg_2 = "ExecutionPolicy Bypass" ascii wide nocase
        $arg_3 = " /c " ascii wide nocase
        $arg_4 = "javascript:" ascii wide nocase
    condition:
        filesize >= 76 and filesize < 5MB and $lnk_header at 0 and
        1 of ($host_*) and 1 of ($payload_*) and 1 of ($arg_*)
}

rule Ransom_Script_RecoverySabotage
{
    meta:
        description = "Scripted ransomware combining an extortion message, recovery destruction and file-encryption workflow"
        author = "PYAS Security"
        date = "2026-09-21"
        scope = "PowerShell, batch, Python, JavaScript and VBScript ransomware"
        evidence = "compound condition requires ransom language, recovery sabotage, file traversal, cryptographic behavior and payment or contact instructions"
        attribution = "ransomware capability cluster; not a verified malware-family attribution"
    strings:
        $note_1 = "files\x20have been encrypted" ascii wide nocase
        $note_2 = "your\x20files are encrypted" ascii wide nocase
        $note_3 = "decrypt\x20your files" ascii wide nocase
        $sabotage_1 = "delete shadows" ascii wide nocase
        $sabotage_2 = "shadowcopy delete" ascii wide nocase
        $sabotage_3 = "recoveryenabled no" ascii wide nocase
        $sabotage_4 = "delete catalog" ascii wide nocase
        $traverse_1 = "Get-ChildItem" ascii wide nocase
        $traverse_2 = "os.walk(" ascii wide nocase
        $traverse_3 = "FileSystemObject" ascii wide nocase
        $crypto_1 = "CreateEncryptor" ascii wide nocase
        $crypto_2 = "Fernet(" ascii wide nocase
        $crypto_3 = "CryptEncrypt" ascii wide nocase
        $crypto_4 = "AES" ascii wide nocase
        $pay_1 = "bitcoin" ascii wide nocase
        $pay_2 = ".onion" ascii wide nocase
        $pay_3 = "wallet" ascii wide nocase
        $pay_4 = "contact us" ascii wide nocase
    condition:
        Script_Text_Reasonable and 1 of ($note_*) and 1 of ($sabotage_*) and
        1 of ($traverse_*) and 1 of ($crypto_*) and 1 of ($pay_*)
}

rule Trojan_JS_ObfuscatedLoader
{
    meta:
        description = "Heavily obfuscated JavaScript loader with dynamic decoding and WSH or network-backed execution"
        author = "PYAS Security"
        date = "2026-09-21"
        scope = "JavaScript, JScript, HTML and WSF script content"
        evidence = "structural condition requires repeated hexadecimal identifiers or indexed fragments, character decoding, dynamic evaluation and WSH or network anchors"
        attribution = "generic obfuscated-loader cluster; not a verified malware-family attribution"
    strings:
        $hex_id = /_0x[0-9a-fA-F]{4,}/
        $indexed = /\[[0-9]{1,4}\][ \t]*=[ \t]*['\"][^'\"]{1,12}['\"]/
        $decode_1 = "fromCharCode" ascii wide nocase
        $decode_2 = "charCodeAt" ascii wide nocase
        $decode_3 = "decodeURIComponent" ascii wide nocase
        $decode_4 = "unescape(" ascii wide nocase
        $dynamic_1 = "eval\x28" ascii wide nocase
        $dynamic_2 = "Function\x28" ascii wide
        $dynamic_3 = "constructor(" ascii wide nocase
        $anchor_1 = "ActiveXObject" ascii wide nocase
        $anchor_2 = "WScript" ascii wide nocase
        $anchor_3 = "XMLHTTP" ascii wide nocase
        $anchor_4 = "ADODB\x2EStream" ascii wide nocase
        $anchor_5 = "http://" ascii wide nocase
        $anchor_6 = "https://" ascii wide nocase
    condition:
        Script_Text_Reasonable and (#hex_id >= 12 or #indexed >= 40) and
        2 of ($decode_*) and 1 of ($dynamic_*) and
        1 of ($anchor_1, $anchor_2, $anchor_4) and 1 of ($anchor_3, $anchor_5, $anchor_6)
}

rule Trojan_VBS_ObfuscatedLoader
{
    meta:
        description = "Obfuscated VBScript loader reconstructing commands through character functions before dynamic execution"
        author = "PYAS Security"
        date = "2026-09-21"
        scope = "VBScript, VBE-decoded text and mixed WSF content"
        evidence = "structural condition requires high-volume Chr reconstruction, dynamic execution, COM creation and network, stream or shell anchors"
        attribution = "generic obfuscated-loader cluster; not a verified malware-family attribution"
    strings:
        $chr_1 = /ChrW?\([0-9]{2,3}\)/ nocase
        $chr_2 = /ChrW?\(&H[0-9a-fA-F]{2,4}\)/ nocase
        $dynamic_1 = "ExecuteGlobal" ascii wide nocase
        $dynamic_2 = "Execute(" ascii wide nocase
        $dynamic_3 = "Eval\x28" ascii wide nocase
        $object = "CreateObject(" ascii wide nocase
        $anchor_1 = "WScript\x2EShell" ascii wide nocase
        $anchor_2 = "XMLHTTP" ascii wide nocase
        $anchor_3 = "ADODB\x2EStream" ascii wide nocase
        $anchor_4 = "powershell" ascii wide nocase
        $anchor_5 = "http://" ascii wide nocase
        $anchor_6 = "https://" ascii wide nocase
    condition:
        Script_Text_Reasonable and (#chr_1 + #chr_2 >= 40) and
        1 of ($dynamic_*) and $object and 2 of ($anchor_*)
}

rule Trojan_HTA_ScriptLoader
{
    meta:
        description = "HTML Application loader instantiating a scriptable shell to launch concealed remote or encoded content"
        author = "PYAS Security"
        date = "2026-09-21"
        scope = "HTA, HTML and mixed script files"
        evidence = "compound condition requires HTA identity, COM shell creation, command interpreter, payload source and concealment or decoding"
        attribution = "HTA loader capability cluster; not a verified malware-family attribution"
    strings:
        $hta_1 = "<hta\x3Aapplication" ascii wide nocase
        $hta_2 = "applicationName\x3D" ascii wide nocase
        $object_1 = "ActiveXObject" ascii wide nocase
        $object_2 = "CreateObject(" ascii wide nocase
        $shell_1 = "WScript\x2EShell" ascii wide nocase
        $shell_2 = "Shell.Application" ascii wide nocase
        $host_1 = "powershell" ascii wide nocase
        $host_2 = "cmd.exe" ascii wide nocase
        $host_3 = "mshta" ascii wide nocase
        $payload_1 = "http://" ascii wide nocase
        $payload_2 = "https://" ascii wide nocase
        $payload_3 = "FromBase64String" ascii wide nocase
        $payload_4 = "unescape(" ascii wide nocase
        $stealth_1 = "window.close" ascii wide nocase
        $stealth_2 = "showInTaskBar=\"no\"" ascii wide nocase
        $stealth_3 = "WindowStyle\x20Hidden" ascii wide nocase
    condition:
        Script_Text_Reasonable and 1 of ($hta_*) and 1 of ($object_*) and
        1 of ($shell_*) and 1 of ($host_*) and 1 of ($payload_*) and 1 of ($stealth_*)
}

rule TrojanSpy_HTML_CredentialExfil
{
    meta:
        description = "HTML credential-harvesting page sending password input to an external messaging or webhook endpoint"
        author = "PYAS Security"
        date = "2026-09-21"
        scope = "HTML, HTA and JavaScript phishing content"
        evidence = "compound condition requires password collection, form interception, scripted submission, external exfiltration and navigation control"
        attribution = "credential-phishing capability cluster; not a verified malware-family attribution"
    strings:
        $credential_1 = "type=\"password\"" ascii wide nocase
        $credential_2 = "type\x3D'password'" ascii wide nocase
        $intercept_1 = "preventDefault(" ascii wide nocase
        $intercept_2 = "addEventListener('submit" ascii wide nocase
        $send_1 = "fetch(" ascii wide nocase
        $send_2 = "XMLHttpRequest" ascii wide nocase
        $send_3 = "axios.post" ascii wide nocase
        $exfil_1 = "discord.com/api/webhooks" ascii wide nocase
        $exfil_2 = "discordapp.com/api/webhooks" ascii wide nocase
        $exfil_3 = "api.telegram.org/bot" ascii wide nocase
        $control_1 = "return false" ascii wide nocase
        $control_2 = "window.location" ascii wide nocase
        $control_3 = "location.replace" ascii wide nocase
    condition:
        Script_Text_Reasonable and 1 of ($credential_*) and 1 of ($intercept_*) and
        1 of ($send_*) and 1 of ($exfil_*) and 1 of ($control_*)
}

rule Worm_Script_RemovableSpread
{
    meta:
        description = "Script worm propagating through removable drives with copied payloads and autorun or shortcut artifacts"
        author = "PYAS Security"
        date = "2026-09-21"
        scope = "VBScript, JScript and mixed WSF content"
        evidence = "compound condition requires filesystem drive enumeration, removable selection, self-copy, autorun or shortcut creation and hidden attributes"
        attribution = "removable-media worm capability cluster; not a verified malware-family attribution"
    strings:
        $fs = "Scripting\x2EFileSystemObject" ascii wide nocase
        $drive_1 = ".Drives" ascii wide nocase
        $drive_2 = "DriveType" ascii wide nocase
        $drive_3 = "IsReady" ascii wide nocase
        $copy_1 = "CopyFile" ascii wide nocase
        $copy_2 = "CopyFolder" ascii wide nocase
        $artifact_1 = "autorun.inf" ascii wide nocase
        $artifact_2 = "CreateShortcut" ascii wide nocase
        $artifact_3 = ".lnk" ascii wide nocase
        $hide_1 = "Attributes = 2" ascii wide nocase
        $hide_2 = "Attributes = 6" ascii wide nocase
        $hide_3 = "attrib \x2Bh" ascii wide nocase
    condition:
        Script_Text_Reasonable and $fs and 2 of ($drive_*) and 1 of ($copy_*) and
        2 of ($artifact_*) and 1 of ($hide_*)
}

rule Worm_JS_RemovableSpread
{
    meta:
        description = "JScript worm propagating through removable drives using copied payloads and deceptive shortcuts"
        author = "PYAS Security"
        date = "2026-09-21"
        scope = "JScript and Windows Script Host JavaScript files"
        evidence = "compound condition requires WSH filesystem access, drive enumeration, removable-media logic, copying, shortcuts and hidden attributes"
        attribution = "removable-media worm capability cluster; not a verified malware-family attribution"
    strings:
        $create = "ActiveXObject" ascii wide nocase
        $fs = "Scripting\x2EFileSystemObject" ascii wide nocase
        $drive_1 = ".Drives" ascii wide nocase
        $drive_2 = "DriveType" ascii wide nocase
        $drive_3 = "IsReady" ascii wide nocase
        $copy_1 = "CopyFile" ascii wide nocase
        $copy_2 = "Copy(" ascii wide nocase
        $shortcut_1 = "CreateShortcut" ascii wide nocase
        $shortcut_2 = ".lnk" ascii wide nocase
        $hide_1 = "Attributes" ascii wide nocase
        $hide_2 = "Hidden" ascii wide nocase
    condition:
        Script_Text_Reasonable and $create and $fs and 2 of ($drive_*) and
        1 of ($copy_*) and all of ($shortcut_*) and all of ($hide_*)
}

rule Obfuscated_Script_CharDictionary
{
    meta:
        description = "Batch or hybrid script reconstructing commands from a large randomized single-character dictionary"
        author = "PYAS Security"
        date = "2026-09-21"
        scope = "batch and mislabeled JavaScript or shell-extension text"
        evidence = "structural condition requires many randomized character assignments, heavy variable expansion and chained definitions or high-entropy junk lines"
        attribution = "generic command-obfuscation cluster; not a verified malware-family attribution"
    strings:
        $set_line = /[\r\n][ \t]*set[ \t]+[a-zA-Z0-9_]{4,}=[!-~]/ nocase
        $set_chain = /&&[ \t]*set[ \t]+[a-zA-Z0-9_]{4,}=[!-~]/ nocase
        $expand = /%[a-zA-Z0-9_]{4,}%/
        $js_dict = /[a-zA-Z0-9_]{4,}\[['\"][a-zA-Z0-9_]{4,}['\"]\][ \t]*=[ \t]*['\"][!-~]['\"]/ nocase
        $junk = /(\r|\n)[a-z]{4,}( [a-z]{3,}){6,}[\r\n]/ nocase
    condition:
        Script_Text_Reasonable and
        ((#set_chain >= 20 and #expand >= 35) or
         (#set_line >= 15 and #expand >= 35 and #junk >= 2) or
         (#set_line >= 20 and #js_dict >= 20))
}

rule Trojan_JS_CharMapLoader
{
    meta:
        description = "JavaScript command reconstruction using a large randomized character map and hidden shell launch"
        author = "PYAS Security"
        date = "2026-09-21"
        scope = "JScript and hybrid script cross-family capability cluster"
        evidence = "structural condition requires a large single-character object dictionary, extensive concatenation lookups and hidden non-blocking shell launch arguments"
        attribution = "generic char-map loader capability; corpus comparison did not support reliable Acsogenixx-only attribution"
    strings:
        $dict = /[a-zA-Z0-9_]{4,}\[['\"][a-zA-Z0-9_]{4,}['\"]\][ \t]*=[ \t]*['\"][!-~]['\"]/ nocase
        $lookup = /\+[a-zA-Z0-9_]{4,}\[['\"][a-zA-Z0-9_]{4,}['\"]\]/ nocase
        $launch_1 = ", 0, false" ascii wide nocase
        $launch_2 = ",0,false" ascii wide nocase
    condition:
        Script_Text_Reasonable and #dict >= 30 and #lookup >= 30 and 1 of ($launch_*)
}

rule TrojanDropper_JS_XMLDom
{
    meta:
        description = "Obfuscated JScript dropper decoding Base64 through XML DOM and writing it with ADODB stream"
        author = "PYAS Security"
        date = "2026-09-21"
        scope = "JScript and Windows Script Host JavaScript files"
        evidence = "compound condition requires XML DOM typed-value decoding, Base64 data type, stream or COM creation, dynamic evaluation and string-level obfuscation"
        attribution = "dropper capability cluster; not a verified malware-family attribution"
    strings:
        $dom_1 = "nodeTypedValue" ascii wide nocase
        $base64 = "bin.base64" ascii wide nocase
        $stream_1 = "ADODB\x2EStream" ascii wide nocase
        $stream_2 = "CreateObject" ascii wide nocase
        $eval_1 = "eval\x28" ascii wide nocase
        $eval_2 = "Function\x28" ascii wide nocase
        $obf_1 = "\\x6D\\x69\\x63\\x72\\x6F\\x73\\x6F\\x66\\x74" ascii nocase
        $obf_2 = "\\u0070\\u0072\\u006f\\u0074\\u006f\\u0074\\u0079\\u0070\\u0065" ascii nocase
        $obf_3 = "String[\"prototype\"]" ascii nocase
    condition:
        Script_Text_Reasonable and $dom_1 and $base64 and 1 of ($stream_*) and
        1 of ($eval_*) and 1 of ($obf_*)
}

rule Trojan_VBS_GuLoader
{
    meta:
        description = "GuLoader script combining a decoy-function surface with a distinctive multilingual filler lexicon"
        author = "PYAS Security"
        date = "2026-09-21"
        scope = "VBScript files; high-confidence family cluster"
        evidence = "compound condition requires multiple uncommon decoy intrinsics, delayed or error-suppressed launch and at least five independently recurring family-cluster filler tokens"
        attribution = "family label follows corpus taxonomy and a high-specificity recurring lexicon; generic decoy loaders are excluded"
    strings:
        $decoy_1 = "FormatCurrency(" ascii wide nocase
        $decoy_2 = "FormatPercent(" ascii wide nocase
        $decoy_3 = "TimeSerial(" ascii wide nocase
        $decoy_4 = "TimeValue(" ascii wide nocase
        $decoy_5 = "RightB(" ascii wide nocase
        $decoy_6 = "FileLen(" ascii wide nocase
        $decoy_7 = "FreeFile" ascii wide nocase
        $delay_1 = "WScript\x2ESleep" ascii wide nocase
        $delay_2 = "On\x20Error Resume Next" ascii wide nocase
        $launch_1 = "Shell.Application" ascii wide nocase
        $launch_2 = "WScript\x2EShell" ascii wide nocase
        $launch_3 = "GetObject(" ascii wide nocase
        $launch_4 = "winmgmts:" ascii wide nocase
        $family_1 = "substrin" ascii wide nocase
        $family_2 = "filmcensurernes" ascii wide nocase
        $family_3 = "azophosphore" ascii wide nocase
        $family_4 = "fyringssedlen" ascii wide nocase
        $family_5 = "sunward" ascii wide nocase
        $family_6 = "melampsora" ascii wide nocase
        $family_7 = "kinkajous" ascii wide nocase
        $family_8 = "elevraads" ascii wide nocase
        $family_9 = "volumette" ascii wide nocase
        $family_10 = "oligocene" ascii wide nocase
    condition:
        Script_Text_Reasonable and 4 of ($decoy_*) and 1 of ($delay_*) and
        1 of ($launch_*) and 5 of ($family_*)
}

rule Trojan_VBS_DecoyLoader
{
    meta:
        description = "Obfuscated VBScript loader with a large decoy-function surface and delayed COM-based launch"
        author = "PYAS Security"
        date = "2026-09-21"
        scope = "VBScript and mixed WSF content; cross-family capability cluster"
        evidence = "compound condition requires multiple uncommon decoy intrinsics, timing or error suppression and COM, WMI or shell launch behavior"
        attribution = "generic decoy-loader capability; high-confidence GuLoader workflows are reported separately"
    strings:
        $decoy_1 = "FormatCurrency(" ascii wide nocase
        $decoy_2 = "FormatPercent(" ascii wide nocase
        $decoy_3 = "TimeSerial(" ascii wide nocase
        $decoy_4 = "TimeValue(" ascii wide nocase
        $decoy_5 = "RightB(" ascii wide nocase
        $decoy_6 = "FileLen(" ascii wide nocase
        $decoy_7 = "FreeFile" ascii wide nocase
        $delay_1 = "WScript\x2ESleep" ascii wide nocase
        $delay_2 = "On\x20Error Resume Next" ascii wide nocase
        $launch_1 = "Shell.Application" ascii wide nocase
        $launch_2 = "WScript\x2EShell" ascii wide nocase
        $launch_3 = "GetObject(" ascii wide nocase
        $launch_4 = "winmgmts:" ascii wide nocase
        $family_1 = "ws4q8x66sc" ascii wide nocase
        $family_2 = "bin.base64" ascii wide nocase
    condition:
        Script_Text_Reasonable and 3 of ($decoy_*) and 1 of ($delay_*) and
        1 of ($launch_*) and (1 of ($family_*) or #decoy_1 + #decoy_2 + #decoy_3 + #decoy_4 >= 8) and
        not Trojan_VBS_GuLoader
}

rule TrojanDropper_VBS_PowerShell
{
    meta:
        description = "VBScript dropper staging an encoded PowerShell payload with registry or filesystem persistence"
        author = "PYAS Security"
        date = "2026-09-21"
        scope = "VBScript and mixed WSF files"
        evidence = "compound condition requires WSH shell use, explicit PowerShell path or encoded command, environment expansion, persistence or stream writing and execution"
        attribution = "dropper capability cluster; not a verified malware-family attribution"
    strings:
        $shell = "WScript\x2EShell" ascii wide nocase
        $ps_1 = "SysWOW64\\WindowsPowerShell\\v1.0\\powershell.exe" ascii wide nocase
        $ps_2 = "EncodedCommand" ascii wide nocase
        $ps_3 = "-ExecutionPolicy Bypass" ascii wide nocase
        $env = "ExpandEnvironmentStrings" ascii wide nocase
        $persist_1 = "RegWrite" ascii wide nocase
        $persist_2 = "CurrentVersion\\Run" ascii wide nocase
        $persist_3 = "Startup" ascii wide nocase
        $stage_1 = "ADODB\x2EStream" ascii wide nocase
        $stage_2 = "bin.base64" ascii wide nocase
        $exec_1 = "ShellExecute" ascii wide nocase
        $exec_2 = ".Run " ascii wide nocase
        $exec_3 = ".Run(" ascii wide nocase
    condition:
        Script_Text_Reasonable and $shell and 2 of ($ps_*) and $env and
        1 of ($persist_*) and 1 of ($stage_*) and 1 of ($exec_*)
}

rule TrojanDownloader_JS_EncodedPowerShell
{
    meta:
        description = "JScript loader reconstructing a Base64 PowerShell download, archive extraction and persistence chain"
        author = "PYAS Security"
        date = "2026-09-21"
        scope = "JScript family cluster"
        evidence = "compound condition requires encoded PowerShell vocabulary, Base64 decode, byte writing, archive handling, process launch and registry persistence"
        attribution = "family-dependent loader cluster; not a verified single-family attribution"
    strings:
        $ps_1 = "frombase64string" ascii wide nocase
        $ps_2 = "writeallbytes" ascii wide nocase
        $archive_1 = "system\x2Eio.compression.zipfile" ascii wide nocase
        $archive_2 = "compression\x2Efilesystem" ascii wide nocase
        $exec_1 = "start-process" ascii wide nocase
        $exec_2 = "powershell.exe" ascii wide nocase
        $persist_1 = "new-itemproperty" ascii wide nocase
        $persist_2 = "currentversion" ascii wide nocase
        $encoding_1 = "\\x20" ascii nocase
        $encoding_2 = "\\x27" ascii nocase
        $encoding_3 = "\\x5c" ascii nocase
    condition:
        Script_Text_Reasonable and all of ($ps_*) and 1 of ($archive_*) and
        1 of ($exec_*) and 1 of ($persist_*) and 2 of ($encoding_*)
}

rule Backdoor_Linux_SSHSpread
{
    meta:
        description = "Linux bot script spreading with default credentials over SSH while establishing boot persistence"
        author = "PYAS Security"
        date = "2026-09-21"
        scope = "POSIX shell bot and worm scripts"
        evidence = "compound condition requires sshpass and SCP propagation, disabled host-key checks, default-device credentials, rc.local persistence and competing-process termination"
        attribution = "Linux bot propagation cluster; corpus may label members as IRCBot"
    strings:
        $spread_1 = "sshpass" ascii nocase
        $spread_2 = " scp " ascii nocase
        $spread_3 = "StrictHostKeyChecking=no" ascii nocase
        $cred_1 = "pi\x40$IP" ascii nocase
        $cred_2 = "raspberry" ascii nocase
        $persist_1 = "/etc/rc.local" ascii nocase
        $persist_2 = "sudo reboot" ascii nocase
        $kill_1 = "killall minerd" ascii nocase
        $kill_2 = "killall zmap" ascii nocase
        $kill_3 = "killall kaiten" ascii nocase
    condition:
        Script_Text_Reasonable and all of ($spread_*) and all of ($cred_*) and
        all of ($persist_*) and 2 of ($kill_*)
}

rule Exploit_RTF_EmbeddedObject
{
    meta:
        description = "RTF exploit document containing an automatically updated embedded binary object with abnormal object-data padding"
        author = "PYAS Security"
        date = "2026-09-21"
        scope = "RTF documents carrying Equation Editor or related OLE exploit objects"
        evidence = "compound condition requires RTF object and objdata controls, automatic update, binary data, explicit object dimensions and repeated zero padding"
        attribution = "exploit technique cluster covering CVE-2017-11882, CVE-2018-0798 and related object-delivery variants"
    strings:
        $rtf = "{\\rtf1" ascii nocase
        $object = "\\object" ascii nocase
        $objdata = "\\objdata" ascii nocase
        $update = "\\objupdate" ascii nocase
        $binary = "\\bin" ascii nocase
        $width = "\\objw" ascii nocase
        $height = "\\objh" ascii nocase
    condition:
        filesize > 8KB and filesize < 10MB and all of them
}

rule TrojanDownloader_PS_StagedExecution
{
    meta:
        description = "PowerShell network retrieval followed by direct script or process execution"
        author = "PYAS Security"
        date = "2026-09-21"
        scope = "PowerShell and embedded PowerShell command content"
        evidence = "compound condition requires PowerShell networking, a download method, remote URI, execution primitive and independent staging, delay or window-control behavior; execution-policy bypass alone is insufficient"
        attribution = "capability cluster; not a verified malware-family attribution"
    strings:
        $client_1 = "Net\x2EWebClient" ascii wide nocase
        $client_2 = "Invoke\x2DWebRequest" ascii wide nocase
        $client_3 = "Start\x2DBitsTransfer" ascii wide nocase
        $download_1 = "DownloadFile" ascii wide nocase
        $download_2 = "DownloadString" ascii wide nocase
        $download_3 = "-OutFile" ascii wide nocase
        $remote_1 = "http://" ascii wide nocase
        $remote_2 = "https://" ascii wide nocase
        $exec_1 = "Start-Process" ascii wide nocase
        $exec_2 = "Invoke\x2DExpression" ascii wide nocase
        $exec_3 = "IEX(" ascii wide nocase
        $evasion_1 = "-ExecutionPolicy Bypass" ascii wide nocase
        $evasion_2 = "-EncodedCommand" ascii wide nocase
        $evasion_3 = "-enc " ascii wide nocase
        $evasion_4 = "FromBase64String" ascii wide nocase
        $context_1 = "Start-Sleep" ascii wide nocase
        $context_2 = "WindowStyle" ascii wide nocase
        $context_3 = "$env:APPDATA" ascii wide nocase
        $context_4 = "$env:TEMP" ascii wide nocase
    condition:
        Script_Text_Reasonable and 1 of ($client_*) and 1 of ($download_*) and
        1 of ($remote_*) and 1 of ($context_*) and
        (($exec_2 or $exec_3) or ($exec_1 and 1 of ($evasion_*))) and
        for any of ($client_*) : (
            for any i in (1..#) : (any of ($remote_*) in (@[i] - 8192..@[i] + 8192))
        )
}

rule TrojanDownloader_JS_MalBehav
{
    meta:
        description = "MalBehav-style JavaScript loader using generated hexadecimal identifiers, embedded decoders and dynamic execution"
        author = "PYAS Security"
        date = "2026-09-21"
        scope = "JScript and heavily obfuscated JavaScript family cluster"
        evidence = "structural condition requires dense generated identifiers or conditional-compilation arrays, character and URI decoding, dynamic evaluation and a WSH or network anchor"
        attribution = "family label follows corpus taxonomy and stable decoder grammar; embedded provenance not required"
    strings:
        $hex_id = /_0x[0-9a-fA-F]{4,}/
        $alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/=" ascii
        $decode_1 = "fromCharCode" ascii wide nocase
        $decode_2 = "charCodeAt" ascii wide nocase
        $decode_3 = "decodeURIComponent" ascii wide nocase
        $dynamic_1 = "eval\x28" ascii wide nocase
        $dynamic_2 = "Function\x28" ascii wide nocase
        $conditional = "/*@cc_on" ascii nocase
        $array = "new Array" ascii wide nocase
        $anchor_1 = "WScript" ascii wide nocase
        $anchor_2 = "ActiveXObject" ascii wide nocase
        $anchor_3 = "XMLHTTP" ascii wide nocase
        $anchor_4 = "http://" ascii wide nocase
        $anchor_5 = "https://" ascii wide nocase
    condition:
        Script_Text_Reasonable and
        ((#hex_id >= 20 and $alphabet and all of ($decode_*) and 1 of ($dynamic_*) and 1 of ($anchor_*)) or
         ($conditional and $array and 1 of ($decode_*) and 1 of ($dynamic_*) and 1 of ($anchor_*)))
}

rule Trojan_JS_WSHDynamicEval
{
    meta:
        description = "Obfuscated Windows Script Host JavaScript using runtime string reconstruction and dynamic evaluation"
        author = "PYAS Security"
        date = "2026-09-21"
        scope = "JScript, JavaScript and mixed WSF content"
        evidence = "compound condition requires WSH context, dynamic evaluation, character or escape decoding, and COM, shell or network behavior"
        attribution = "generic obfuscated-loader capability; not a verified malware-family attribution"
    strings:
        $host_1 = "WScript" ascii wide nocase
        $hex_id = /_0x[0-9a-fA-F]{4,}/
        $dynamic_1 = "eval\x28" ascii wide nocase
        $dynamic_2 = "Function\x28" ascii wide nocase
        $decode_1 = "fromCharCode" ascii wide nocase
        $decode_2 = "charCodeAt" ascii wide nocase
        $decode_3 = "decodeURIComponent" ascii wide nocase
        $com = "ActiveXObject" ascii wide nocase
        $behavior_2 = "XMLHTTP" ascii wide nocase
    condition:
        Script_Text_Reasonable and $host_1 and 1 of ($dynamic_*) and
        #hex_id >= 12 and 2 of ($decode_*) and $com and $behavior_2
}

rule Trojan_JS_TypedValue
{
    meta:
        description = "JScript loader using XML DOM typed values and dynamic code execution to materialize payload data"
        author = "PYAS Security"
        date = "2026-09-21"
        scope = "JScript and Windows Script Host JavaScript files"
        evidence = "compound condition requires XML typed-value access, dynamic evaluation, payload execution and Base64, stream or COM object handling"
        attribution = "typed-value loader capability cluster; not a verified malware-family attribution"
    strings:
        $typed = "nodeTypedValue" ascii wide nocase
        $dynamic_1 = "eval\x28" ascii wide nocase
        $dynamic_2 = "Function\x28" ascii wide nocase
        $run_1 = ".Run(" ascii wide nocase
        $run_2 = "ShellExecute" ascii wide nocase
        $material_1 = "bin.base64" ascii wide nocase
        $material_2 = "ADODB\x2EStream" ascii wide nocase
        $material_3 = "CreateObject" ascii wide nocase
        $material_4 = "createElement" ascii wide nocase
    condition:
        Script_Text_Reasonable and $typed and 1 of ($dynamic_*) and 1 of ($run_*) and
        2 of ($material_*)
}

rule Trojan_Script_COMNetLoader
{
    meta:
        description = "WSH script network loader combining COM retrieval with payload execution"
        author = "PYAS Security"
        date = "2026-09-21"
        scope = "VBScript, JScript and mixed WSF content"
        evidence = "compound condition requires COM object creation, WSH shell, remote URI, payload execution and HTTP response, stream or XML client behavior"
        attribution = "capability cluster; not a verified malware-family attribution"
    strings:
        $create_1 = "CreateObject(" ascii wide nocase
        $create_2 = "GetObject(" ascii wide nocase
        $shell = "WScript\x2EShell" ascii wide nocase
        $remote_1 = "http://" ascii wide nocase
        $remote_2 = "https://" ascii wide nocase
        $exec_1 = ".Run " ascii wide nocase
        $exec_2 = ".Run(" ascii wide nocase
        $exec_3 = "ShellExecute" ascii wide nocase
        $net_1 = "XMLHTTP" ascii wide nocase
        $net_2 = "responseBody" ascii wide nocase
        $net_3 = "ADODB\x2EStream" ascii wide nocase
        $net_4 = "WinHttpRequest" ascii wide nocase
    condition:
        Script_Text_Reasonable and 1 of ($create_*) and $shell and 1 of ($remote_*) and
        1 of ($exec_*) and 2 of ($net_*)
}

rule Trojan_JS_WSHEvalLoader
{
    meta:
        description = "Windows Script Host JavaScript dynamically evaluating code around COM shell construction"
        author = "PYAS Security"
        date = "2026-09-21"
        scope = "JScript and mixed WSF content"
        evidence = "compound condition requires WSH context, dynamic evaluation, COM object creation, shell or network behavior and an obfuscation marker"
        attribution = "generic WSH loader capability; not a verified malware-family attribution"
    strings:
        $host = "WScript" ascii wide nocase
        $hex_id = /_0x[0-9a-fA-F]{4,}/
        $dynamic_1 = "eval\x28" ascii wide nocase
        $dynamic_2 = "Function\x28" ascii wide nocase
        $com_1 = "CreateObject" ascii wide nocase
        $com_2 = "ActiveXObject" ascii wide nocase
        $behavior_2 = "XMLHTTP" ascii wide nocase
        $obf_1 = "fromCharCode" ascii wide nocase
        $obf_2 = "charCodeAt" ascii wide nocase
        $obf_3 = "String.prototype" ascii wide nocase
        $obf_4 = "\\u00" ascii nocase
    condition:
        Script_Text_Reasonable and $host and 1 of ($dynamic_*) and 1 of ($com_*) and
        #hex_id >= 12 and $behavior_2 and 1 of ($obf_*)
}

rule Trojan_JS_DOMDecoder
{
    meta:
        description = "JScript payload decoder using XML typed values, dynamic evaluation and COM-backed materialization"
        author = "PYAS Security"
        date = "2026-09-21"
        scope = "JScript and Windows Script Host JavaScript files"
        evidence = "compound condition requires nodeTypedValue, dynamic execution, and two independent Base64, stream, COM or XML DOM materialization signals"
        attribution = "DOM-decoder capability cluster; not a verified malware-family attribution"
    strings:
        $typed = "nodeTypedValue" ascii wide nocase
        $dynamic_1 = "eval\x28" ascii wide nocase
        $dynamic_2 = "Function\x28" ascii wide nocase
        $material_1 = "bin.base64" ascii wide nocase
        $material_2 = "ADODB\x2EStream" ascii wide nocase
        $material_3 = "CreateObject" ascii wide nocase
        $material_4 = "createElement" ascii wide nocase
        $material_5 = "Microsoft.XMLDOM" ascii wide nocase
    condition:
        Script_Text_Reasonable and $typed and 1 of ($dynamic_*) and 2 of ($material_*)
}

rule Trojan_VBS_ObfuscatedCOM
{
    meta:
        description = "Obfuscated VBScript loader combining COM retrieval, response handling, shell execution and decoy intrinsics"
        author = "PYAS Security"
        date = "2026-09-21"
        scope = "VBScript and mixed WSF content"
        evidence = "compound condition requires COM creation, WSH shell execution, response data and multiple uncommon decoy or anti-analysis intrinsics"
        attribution = "obfuscated-loader capability cluster; includes GuLoader-related scripts"
    strings:
        $create = "CreateObject(" ascii wide nocase
        $shell = "WScript\x2EShell" ascii wide nocase
        $response_1 = "responseBody" ascii wide nocase
        $response_2 = "responseText" ascii wide nocase
        $exec_1 = ".Run " ascii wide nocase
        $exec_2 = ".Run(" ascii wide nocase
        $decoy_1 = "FormatCurrency(" ascii wide nocase
        $decoy_2 = "FormatPercent(" ascii wide nocase
        $decoy_3 = "TimeSerial(" ascii wide nocase
        $decoy_4 = "TimeValue(" ascii wide nocase
        $decoy_5 = "RightB(" ascii wide nocase
        $decoy_6 = "FileLen(" ascii wide nocase
        $decoy_7 = "FreeFile" ascii wide nocase
    condition:
        Script_Text_Reasonable and $create and $shell and 1 of ($response_*) and
        1 of ($exec_*) and 2 of ($decoy_*)
}

rule TrojanDownloader_JS_WSHNetLoader
{
    meta:
        description = "WSH JavaScript loader using ActiveX shell execution around an encoded or reconstructed network stage"
        author = "PYAS Security"
        date = "2026-09-21"
        scope = "JScript and Windows Script Host JavaScript files"
        evidence = "compound condition requires WScript, ActiveX, WSH shell, process launch, function-based reconstruction and encoded data, a network object, or a reconstructed file or script delivery chain"
        attribution = "capability cluster; not a verified malware-family attribution"
    strings:
        $host = "WScript" ascii wide nocase
        $activex = "ActiveXObject" ascii wide nocase
        $shell = "WScript\x2EShell" ascii wide nocase
        $run_1 = ".Run(" ascii wide nocase
        $run_2 = ".Run " ascii wide nocase
        $construct_1 = "Function\x28" ascii wide nocase
        $construct_2 = "fromCharCode" ascii wide nocase
        $payload_1 = "FromBase64String" ascii wide nocase
        $payload_2 = "XMLHTTP" ascii wide nocase
        $payload_3 = "http://" ascii wide nocase
        $payload_4 = "https://" ascii wide nocase
        $fs = "Scripting\x2EFileSystemObject" ascii wide nocase
        $script_host = "WScript\x2ESleep" ascii wide nocase
        $stage_ps = "powershell" ascii wide nocase
        $conceal_1 = "bypass" ascii wide nocase
        $conceal_2 = "FromBase64String" ascii wide nocase
        $conceal_3 = " -nop " ascii wide nocase
        $conceal_4 = "DownloadString" ascii wide nocase
        $conceal_5 = " -enc " ascii wide nocase
        $drop_1 = "ADODB\x2EStream" ascii wide nocase
        $drop_2 = "SaveToFile" ascii wide nocase
        $drop_3 = "ResponseBody" ascii wide nocase
        $fetch = "WinHttpRequest" ascii wide nocase
$host_call = ".Run(" ascii wide nocase
        $decode_chars = "fromCharCode" ascii wide
        $slice = "substr(" ascii wide nocase
        $dispatch = "eval\x28" ascii wide
        $wait = "WScript\x2ESleep" ascii wide nocase
        $hidden = "hidden" ascii wide nocase
        $file = ".exe" ascii wide nocase
    condition:
        Script_Text_Reasonable and $host and $activex and $shell and 1 of ($run_*) and
        1 of ($construct_*) and (1 of ($payload_1, $payload_2) or
         (1 of ($payload_3, $payload_4) and
          (($construct_2 and ($fs or $script_host)) or
           ($stage_ps and 1 of ($conceal_*)) or
           ($host_call and $slice and (($decode_chars and $hidden and #decode_chars >= 2) or
            ($wait and $file and $dispatch))) or
           (2 of ($drop_*) and $fetch))))
}

rule Trojan_Script_EncodedAssembly
{
    meta:
        description = "PowerShell encoded assembly or byte payload reconstructed and executed from memory or a staged file"
        author = "PYAS Security"
        date = "2026-09-21"
        scope = "PowerShell plus JScript, VBScript or command files embedding PowerShell content"
        evidence = "compound condition requires PowerShell-qualified Base64 conversion plus qualified reflection or byte writing and explicit execution syntax"
        attribution = "encoded-loader capability cluster; not a verified malware-family attribution"
    strings:
        $decode_1 = "[Convert]\x3A:FromBase64String" ascii wide nocase
        $decode_2 = "[System.Convert]\x3A:FromBase64String" ascii wide nocase
        $material_1 = "[Reflection.Assembly]::Load" ascii wide nocase
        $material_2 = "[System.Reflection.Assembly]::Load" ascii wide nocase
        $material_3 = "[IO.File]::WriteAllBytes" ascii wide nocase
        $material_4 = "[System.IO.File]::WriteAllBytes" ascii wide nocase
        $exec_1 = "Start-Process" ascii wide nocase
        $exec_2 = ".EntryPoint\x2EInvoke" ascii wide nocase
        $exec_3 = "::Load\x28" ascii wide nocase
        $ps_1 = "powershell" ascii wide nocase
        $ps_2 = "New-Object" ascii wide nocase
        $ps_3 = "$env:" ascii wide nocase
    condition:
        Script_Text_Reasonable and 1 of ($decode_*) and 1 of ($material_*) and
        1 of ($exec_*) and 1 of ($ps_*)
}

rule Trojan_JS_FragmentedCOM
{
    meta:
        description = "JScript loader reconstructing Windows Script Host, COM network and stream object names from fragmented literals"
        author = "PYAS Security"
        date = "2026-09-21"
        scope = "JScript and Windows Script Host files; cross-family capability cluster"
        evidence = "structural condition requires seven independently meaningful fragments spanning WSH, COM creation, HTTP retrieval, response handling, stream persistence and temporary staging"
        attribution = "fragmented COM-loader capability; compatible with but not exclusively attributed to Nemucod"
    strings:
        $frag_1 = "WScrip" ascii wide nocase
        $frag_2 = "reateO" ascii wide nocase
        $frag_3 = "ADODB\x2E" ascii wide nocase
        $frag_4 = "save\x54" ascii wide nocase
        $frag_5 = "Resp" ascii wide nocase
        $frag_6 = "MSXML" ascii wide nocase
        $frag_7 = "HTTP" ascii wide nocase
        $frag_8 = "\x25TE" ascii wide nocase
        $split_1 = "Create" ascii wide nocase
        $split_2 = "save\x54o" ascii wide nocase
        $split_3 = "TEMP%" ascii wide nocase
        $split_4 = ".XMLHT" ascii wide nocase
    condition:
        Script_Text_Reasonable and
        (7 of ($frag_*) or ($frag_1 and $frag_3 and $frag_6 and all of ($split_*)))
}

rule Trojan_JS_ResponseEval
{
    meta:
        description = "JScript downloader retrieving a remote response through an ActiveX HTTP client and directly evaluating the returned code"
        author = "PYAS Security"
        date = "2026-09-21"
        scope = "JScript and Windows Script Host files; downloader capability cluster"
        evidence = "compound condition requires ActiveX construction, an XMLHTTP or WinHTTP client, request open and send operations, response-text access and dynamic evaluation"
        attribution = "generic response-evaluation downloader; compatible with several script malware families"
    strings:
        $activex = "ActiveXObject" ascii wide nocase
        $client_1 = "Msxml2.XMLHTTP" ascii wide nocase
        $client_2 = "Microsoft.XMLHTTP" ascii wide nocase
        $client_3 = "WinHttp.WinHttpRequest" ascii wide nocase
        $open = ".open(" ascii wide nocase
        $get_fragment = "\"G\"+\"E\"+\"T\"" ascii wide nocase
        $send = ".send(" ascii wide nocase
        $response = "responseText" ascii wide nocase
        $eval = "eval\x28" ascii wide nocase
        $eval_wrapper = /function[ \t]+[A-Za-z_][A-Za-z0-9_]{2,}\([A-Za-z_][A-Za-z0-9_]{2,}\)[ \t]*\{[ \t\r\n]*eval\([A-Za-z_][A-Za-z0-9_]{2,}\);[ \t\r\n]*\}/ nocase
        $scheme_1 = "http" ascii wide nocase
        $scheme_2 = "https" ascii wide nocase
    condition:
        Script_Text_Reasonable and $activex and 1 of ($client_*) and 1 of ($open, $get_fragment) and $send and
        $response and $eval and $eval_wrapper and 1 of ($scheme_*)
}

rule Trojan_VBS_StagedEncoder
{
    meta:
        description = "VBScript staged encoder using repeated long encoded-call arguments, randomized constants and byte-length padding"
        author = "PYAS Security"
        date = "2026-09-21"
        scope = "VBScript and mixed WSF content; obfuscated loader capability cluster"
        evidence = "structural condition requires repeated encoded function calls plus independently repeated randomized constant declarations and LenB-based padding"
        attribution = "generic staged VBScript encoder; not a verified malware-family attribution"
    strings:
        $lenb = "LenB(" ascii wide nocase
        $encoded_call = /Call[ \t]+[A-Za-z][A-Za-z0-9_]{5,20}\([ \t]*["'][A-Za-z0-9#]{60,}["']\)/ nocase
        $random_const = /Const[ \t]+[A-Za-z][A-Za-z0-9_]{5,20}[ \t]*=[ \t]*["'][A-Za-z]{6,20}["']/ nocase
    condition:
        Script_Text_Reasonable and $lenb and #encoded_call >= 10 and #random_const >= 10
}

rule Trojan_VBS_DecoyCorpus
{
    meta:
        description = "VBScript loader padded with long randomized procedure names, multilingual comment corpus and inert formatting branches"
        author = "PYAS Security"
        date = "2026-09-21"
        scope = "VBScript and mixed WSF content; obfuscated loader capability cluster"
        evidence = "structural condition requires a long multi-argument procedure signature, a dense comment-word corpus, multiple formatting decoys and stringified numeric comparison logic"
        attribution = "generic decoy-corpus capability; related to GuLoader-style padding but not family-exclusive"
    strings:
        $procedure = /[\r\n]Sub[ \t]+[A-Za-z][A-Za-z0-9]{12,}\([A-Za-z][A-Za-z0-9]{12,},[A-Za-z][A-Za-z0-9]{12,},[A-Za-z][A-Za-z0-9]{12,}/ nocase
        $comment_words = /[\r\n]'[A-Za-z]{5,}( [A-Za-z][A-Za-z0-9]{4,}){2,}/ nocase
        $decoy_1 = "FormatPercent(" ascii wide nocase
        $decoy_2 = "FormatDateTime(" ascii wide nocase
        $decoy_3 = "TimeValue(" ascii wide nocase
        $cstr = "cstr(" ascii wide nocase
    condition:
        Script_Text_Reasonable and $procedure and #comment_words >= 20 and
        2 of ($decoy_*) and $cstr
}

rule Trojan_BAT_SubstringRebuild
{
    meta:
        description = "Batch payload reconstruction through a dense sequence of one-character environment substring expansions"
        author = "PYAS Security"
        date = "2026-09-21"
        scope = "batch and command-script content; obfuscated loader capability cluster"
        evidence = "structural condition requires command-shell setup, more than one hundred one-character substring expansions and an echoed reconstructed command"
        attribution = "generic batch reconstruction capability; not a verified malware-family attribution"
    strings:
        $echo_off = "@echo off" ascii wide nocase
        $slice = /%[A-Za-z0-9_]{6,}:~[0-9]{1,4},1%/
        $echo = "echo %%" ascii wide nocase
    condition:
        Script_Text_Reasonable and $echo_off and #slice >= 100 and $echo
}

rule Trojan_JS_UnicodeShiftDecoder
{
    meta:
        description = "JavaScript loader decoding a Unicode payload through per-character arithmetic shifting before dynamic evaluation"
        author = "PYAS Security"
        date = "2026-09-21"
        scope = "JavaScript and JScript files; obfuscated decoder capability cluster"
        evidence = "compound condition requires dynamic evaluation, character-code decoding, empty-string splitting and an explicit numeric subtraction shift"
        attribution = "generic Unicode shift-decoder capability; not a verified malware-family attribution"
    strings:
        $eval = "eval\x28" ascii wide nocase
        $from_char = "String.fromCharCode" ascii wide nocase
        $char_code = "charCodeAt(0)" ascii wide nocase
        $split = ".split(\"\")" ascii wide nocase
        $shift = /\+[A-Za-z][A-Za-z0-9_]{0,12}[ \t]*-[ \t]*\+[0-9]{3,5}/ wide
    condition:
        Script_Text_Reasonable and all of them
}

rule Trojan_LNK_WildcardPowerShell
{
    meta:
        description = "Windows shortcut invoking PowerShell to retrieve a remote payload through wildcard-obfuscated command syntax"
        author = "PYAS Security"
        date = "2026-09-21"
        scope = "Windows LNK files and shortcut-like binary content"
        evidence = "compound condition requires a valid Shell Link header, PowerShell, a remote HTTP URI and a literal wildcard path fragment used for command obfuscation"
        attribution = "shortcut PowerShell-loader capability; not a verified malware-family attribution"
    strings:
        $lnk_header = { 4C 00 00 00 01 14 02 00 00 00 00 00 C0 00 00 00 00 00 00 46 }
        $powershell = "powershell.exe" ascii wide nocase
        $remote_1 = "http://" ascii wide nocase
        $remote_2 = "https://" ascii wide nocase
        $wildcard = "\\*" ascii wide
    condition:
        filesize >= 76 and filesize < 5MB and $lnk_header at 0 and $powershell and
        1 of ($remote_*) and $wildcard
}

rule Trojan_JS_HashDelimitedLoader
{
    meta:
        description = "JScript loader restoring hash-delimited source code before dynamically constructing a COM download and execution chain"
        author = "PYAS Security"
        date = "2026-09-21"
        scope = "JScript and Windows Script Host files; obfuscated downloader capability cluster"
        evidence = "compound condition requires hash-delimiter removal with dynamic evaluation and at least three restored ActiveX, HTTP, stream persistence or rundll32 execution fragments"
        attribution = "generic hash-delimited loader capability; compatible with MalBehav-style decoder variants"
    strings:
        $eval = "eval\x28" ascii wide nocase
        $strip_hash = ".split(\"#\").join(\"\")" ascii wide nocase
        $activex = "A#c#t#i#v#e#X#O#b#j#e#c#t" ascii wide nocase
        $http = "h#t#t#p#:#/#/" ascii wide nocase
        $adodb = "A#D#O#D#B#.#S#t#r#e#a#m" ascii wide nocase
        $msxml = "M#S#X#M#L#2#.#X#M#L#H#T#T#P" ascii wide nocase
        $save = "S#a#v#e#T#o#F#i#l#e" ascii wide nocase
        $rundll32 = "r#u#n#d#l#l#3#2" ascii wide nocase
    condition:
        Script_Text_Reasonable and $eval and $strip_hash and 3 of ($activex, $http, $adodb, $msxml, $save, $rundll32)
}

rule Trojan_JS_TrigTableDecoder
{
    meta:
        description = "JScript decoder reconstructing payload code from dense two-dimensional tables with trigonometric identity control flow"
        author = "PYAS Security"
        date = "2026-09-21"
        scope = "JScript and JavaScript files; obfuscated decoder capability cluster"
        evidence = "structural condition requires dense short-value two-dimensional assignments, paired sine and cosine arithmetic, numeric-base conversion, looping and dynamic evaluation"
        attribution = "generic trigonometric table-decoder capability; compatible with Swabfex-style obfuscation"
    strings:
        $table = /[A-Za-z][A-Za-z0-9_]{0,20}\[[0-9]{1,3}\]\[[0-9]{1,5}\][ \t]*=[ \t]*['"][0-9a-z]{1,4}['"]/ nocase
        $sin = "Math.sin(" ascii wide nocase
        $cos = "Math.cos(" ascii wide nocase
        $parse_int = "parseInt(" ascii wide nocase
        $to_string = ".toString(" ascii wide nocase
        $loop = "while(true)" ascii wide nocase
        $eval = "eval\x28" ascii wide nocase
    condition:
        Script_Text_Reasonable and #table >= 100 and all of ($sin, $cos, $parse_int, $to_string, $loop, $eval)
}

rule Trojan_JS_SparseArrayDecoder
{
    meta:
        description = "JScript payload decoder assembling source from a dense sparse numeric array before joining and evaluating it"
        author = "PYAS Security"
        date = "2026-09-21"
        scope = "JScript and JavaScript files; obfuscated decoder capability cluster"
        evidence = "structural condition requires at least 250 sparse numeric string assignments together with array construction, string joining and dynamic evaluation"
        attribution = "generic sparse-array decoder capability; compatible with several legacy script downloader families"
    strings:
        $assignment = /[A-Za-z_$][A-Za-z0-9_$]{0,20}\[[0-9]{1,5}\][ \t]*=[ \t]*['"][^'"\r\n]{1,16}['"]/ nocase
        $array = "new Array()" ascii wide nocase
        $join = ".join(\"\")" ascii wide nocase
        $eval = "eval\x28" ascii wide nocase
    condition:
        Script_Text_Reasonable and #assignment >= 250 and all of ($array, $join, $eval)
}

rule TrojanDownloader_Linux_BulkArchExecution
{
    meta:
        description = "Repeated cross-architecture fetch, world-writable staging and local payload execution"
        author = "PYAS Security"
        scope = "Shell deployment stagers"
        evidence = "Multiple named CPU architectures linked to repeated fetch, permissions and direct execution"
    strings:
        $fetch_1 = "wget " nocase
        $fetch_2 = "curl " nocase
        $fetch_3 = "tftp " nocase
        $url_1 = "http://"
        $url_2 = "https://"
        $chmod = "chmod\x20777 "
        $execute = "./"
        $arch_1 = "mips" nocase
        $arch_2 = "arm" nocase
        $arch_3 = "x86" nocase
        $arch_4 = "sh4" nocase
        $arch_5 = "m68k" nocase
        $arch_6 = "sparc" nocase
        $arch_7 = "ppc" nocase
        $arch_8 = "i686" nocase
        $arch_9 = "powerpc" nocase
        $arch_10 = "i586" nocase
        $route_1 = "/tmp"
        $route_2 = "/var/run"
        $route_3 = "rm -rf "
        $route_4 = "/dev/shm"
        $route_5 = "/bin/busybox"
    condition:
        Script_Text_Reasonable and filesize < 2MB and 3 of ($arch_*) and
        (#url_1 + #url_2 >= 4) and (#fetch_1 + #fetch_2 + #fetch_3 >= 4) and
        #chmod >= 4 and #execute >= 4 and
        (1 of ($route_*) or 5 of ($arch_*)) and
        for any i in (1..3) : (
            @chmod[i] < @execute[i] and @execute[i] - @chmod[i] < 200
        )
}

rule TrojanDropper_PS_EncodedAssemblyEntry
{
    meta:
        description = "Encoded managed assembly reconstructed in memory and dispatched by a script"
        author = "PYAS Security"
        scope = "PowerShell stages with byte conversion and indirect invocation"
        evidence = "Requires encoded data, managed loading, an invocation mechanism and a separate loader signal"
    strings:
        $b64 = "FromBase64String" ascii wide nocase
        $assembly_1 = "Reflection.Assembly" ascii wide nocase
        $assembly_2 = "[Assembly]::Load" ascii wide nocase
        $load_1 = "::Load\x28" ascii wide nocase
        $load_2 = "::Load \x28" ascii wide nocase
        $entry_1 = ".EntryPoint" ascii wide nocase
        $entry_2 = ".GetMethod(" ascii wide nocase
        $entry_3 = "InvokeMember(" ascii wide nocase
        $invoke_1 = ".Invoke(" ascii wide nocase
        $invoke_2 = "Invoke\x2DExpression" ascii wide nocase
        $invoke_3 = "IEX" ascii wide fullword nocase
        $stage_1 = "GZipStream" ascii wide nocase
        $stage_2 = "DeflateStream" ascii wide nocase
        $stage_3 = "DownloadString" ascii wide nocase
        $stage_4 = "AmsiUtils" ascii wide nocase
        $stage_5 = "DownloadData" ascii wide nocase
        $stage_6 = " -WindowStyle\x20Hidden" ascii wide nocase
        $stage_7 = " -W Hidden" ascii wide nocase
        $stage_8 = " -nop " ascii wide nocase
        $stage_9 = "-EncodedCommand " ascii wide nocase
        $buf_1 = "MemoryStream" ascii wide nocase
        $buf_2 = "[byte[]]" ascii wide nocase
        $buf_3 = "[convert]" ascii wide nocase
        $buf_4 = "[system.convert]" ascii wide nocase
    condition:
        Script_Text_Reasonable and $b64 and 1 of ($assembly_*) and 1 of ($load_*) and
        1 of ($entry_*) and 1 of ($invoke_*) and 1 of ($stage_*) and
        (2 of ($buf_*) or #b64 > 1)
}

rule TrojanDownloader_PS_ProtectionChangeAndLaunch
{
    meta:
        description = "Script reducing Defender protection and launching an executable fetched into user space"
        author = "PYAS Security"
        scope = "PowerShell commands and scripts"
        evidence = "A real-time monitoring or exclusion change plus a user-writable download and local launch"
    strings:
        $disable_1 = "Set-MpPreference" ascii wide nocase
        $disable_2 = "\x2DDisableRealtimeMonitoring" ascii wide nocase
        $exclude_1 = "Add-MpPreference" ascii wide nocase
        $exclude_2 = "\x2DExclusionPath" ascii wide nocase
        $download_1 = "Invoke\x2DWebRequest" ascii wide nocase
        $download_2 = "DownloadFile(" ascii wide nocase
        $download_3 = "Start\x2DBitsTransfer" ascii wide nocase
        $download_4 = "iwr " ascii wide fullword nocase
        $out_1 = "-OutFile" ascii wide nocase
        $out_2 = "-Destination" ascii wide nocase
        $dir_1 = "$env:temp" ascii wide nocase
        $dir_2 = "$env:appdata" ascii wide nocase
        $dir_3 = "\\AppData\\Roaming\\" ascii wide nocase
        $dir_4 = "\\Users\\Public\\" ascii wide nocase
        $launch_1 = "Start-Process" ascii wide nocase
        $launch_2 = "Invoke-Item" ascii wide nocase
        $launch_3 = "WScript\x2EShell" ascii wide nocase
        $bin = ".exe" ascii wide nocase
        $link_1 = "https://" ascii wide nocase
        $link_2 = "http://" ascii wide nocase
    condition:
        Script_Text_Reasonable and (all of ($disable_*) or all of ($exclude_*)) and
        1 of ($download_*) and ($download_2 or 1 of ($out_*)) and
        1 of ($dir_*) and 1 of ($launch_*) and $bin and 1 of ($link_*)
}

rule TrojanDownloader_LNK_RemoteEvalPipeline
{
    meta:
        description = "Windows shortcut with inline PowerShell remote content evaluation"
        author = "PYAS Security"
        scope = "Shell Link files with explicit arguments"
        evidence = "Shell Link header, argument flag, interpreter reference, network retrieval and pipeline evaluation"
    strings:
        $ps_1 = "powershell" ascii wide nocase
        $ps_2 = "pwsh.exe" ascii wide nocase
        $get_1 = "Invoke\x2DWebRequest " ascii wide nocase
        $get_2 = "Invoke-RestMethod " ascii wide nocase
        $get_3 = "iwr " ascii wide nocase
        $get_4 = "irm " ascii wide nocase
        $pipe_1 = /\|[ \t]{0,8}iex\b/ ascii wide nocase
        $pipe_2 = /\|[ \t]{0,8}invoke-expression\b/ ascii wide nocase
        $eval_1 = "DownloadString(" ascii wide nocase
        $eval_2 = "DownloadString (" ascii wide nocase
        $sink_1 = "IEX(" ascii wide nocase
        $sink_2 = "IEX " ascii wide nocase
        $sink_3 = "Invoke\x2DExpression" ascii wide nocase
        $net_1 = "https://" ascii wide nocase
        $net_2 = "http://" ascii wide nocase
        $hide_1 = "hidden" ascii wide nocase
        $hide_2 = "bypass" ascii wide nocase
        $hide_3 = "-nop" ascii wide nocase
        $hide_4 = " -w h" ascii wide nocase
    condition:
        filesize >= 76 and filesize < 20MB and uint32(0) == 0x4c and
        uint32(4) == 0x00021401 and uint32(16) == 0x46000000 and
        (uint32(20) & 0x20) != 0 and 1 of ($ps_*) and 1 of ($net_*) and
        ((1 of ($pipe_*) and 1 of ($get_*)) or
         (1 of ($eval_*) and 1 of ($sink_*) and 1 of ($hide_*)))
}

rule Trojan_JS_NumericEvaluatorNetwork
{
    meta:
        description = "Repeated numeric reconstruction into dynamic JavaScript evaluation coupled to hidden script-host execution"
        author = "PYAS Security"
        scope = "JScript remote code stagers"
        evidence = "Multiple decoder sites, evaluation, host automation and inline remote command execution"
    strings:
        $char = "fromCharCode" ascii wide
        $num = "parseInt(" ascii wide
        $invoke = "eval\x28" ascii wide
        $function = "function\x28" ascii wide
        $host_1 = "ActiveXObject" ascii wide
        $host_2 = "WScript" ascii wide nocase
        $fetch_1 = "https://" ascii wide nocase
        $fetch_2 = "http://" ascii wide nocase
        $exec_1 = "Invoke\x2DExpression" ascii wide nocase
        $exec_2 = "IEX" ascii wide fullword nocase
        $mask_1 = "bypass" ascii wide nocase
        $mask_2 = "WindowStyle" ascii wide nocase
        $mask_3 = " -nop " ascii wide nocase
        $mask_4 = "hidden" ascii wide nocase
    condition:
        Script_Text_Reasonable and #char >= 5 and #num >= 5 and
        $function and $invoke and 1 of ($host_*) and 1 of ($fetch_*) and
        1 of ($exec_*) and 1 of ($mask_*) and
        (#invoke >= 4 or (#char >= 10 and #num >= 10)) and
        for any i in (1..5) : (@num[i] > @char[1] and @num[i] < @invoke[#invoke])
}
rule Trojan_VBS_DynamicTempHost
{
    meta:
        description = "VBScript character reconstruction paired with dynamic dispatch and a staged executable"
        author = "PYAS Security"
        scope = "VBScript and HTA code"
        evidence = "COM shell execution coupled to character arithmetic, string manipulation and a second delivery or persistence mechanism"
    strings:
        $make = "CreateObject" ascii wide nocase
        $host = "WScript\x2EShell" ascii wide nocase
        $exec_1 = "Execute " ascii wide nocase fullword
        $exec_2 = "Execute(" ascii wide nocase
        $exec_3 = "ExecuteGlobal" ascii wide nocase
        $decode_1 = "Chr(" ascii wide nocase
        $decode_2 = "ChrW(" ascii wide nocase
        $decode_3 = "Mid(" ascii wide nocase
        $decode_4 = "Replace\x28" ascii wide nocase
        $decode_5 = "StrReverse(" ascii wide nocase
        $path_1 = "\x25temp%" ascii wide nocase
        $path_2 = "GetSpecialFolder(2)" ascii wide nocase
        $path_3 = "%appdata%" ascii wide nocase
        $file = ".exe" ascii wide nocase
        $stage_1 = ".RegWrite" ascii wide nocase
        $stage_2 = "CurrentVersion\\Run" ascii wide nocase
        $stage_3 = "FromBase64String" ascii wide nocase
        $stage_4 = "WinHttpRequest" ascii wide nocase
        $stage_5 = "XMLHTTP" ascii wide nocase
        $stage_6 = "EncodedCommand" ascii wide nocase
        $stage_7 = "Add-MpPreference" ascii wide nocase
        $stage_8 = "ExecutionPolicy" ascii wide nocase
        $stage_9 = "ADODB\x2EStream" ascii wide nocase
        $stage_10 = "winmgmts:" ascii wide nocase
        $stage_11 = "powershell" ascii wide nocase
    condition:
        Script_Text_Reasonable and $make and $host and 1 of ($exec_*) and
        $decode_1 and 3 of ($decode_*) and 1 of ($path_*) and $file and
        (2 of ($stage_*) or ($stage_1 and #decode_1 >= 6))
}

rule TrojanDownloader_LNK_ConcealedScriptDecode
{
    meta:
        description = "Shortcut instructing a concealed interpreter to decode and directly evaluate a second stage"
        author = "PYAS Security"
        scope = "Windows shortcuts containing a command argument block"
        evidence = "Link header and arguments, interpreter, stealth switches, binary decoding and evaluation linked by proximity"
    strings:
        $shell = "powershell" ascii wide nocase
        $quiet_1 = " -nop" ascii wide nocase
        $quiet_2 = "hidden" ascii wide nocase
        $quiet_3 = "bypass" ascii wide nocase
        $quiet_4 = " -w h" ascii wide nocase
        $quiet_5 = " -ep " ascii wide nocase
        $decode = "FromBase64String" ascii wide nocase
        $text_1 = "GetString(" ascii wide nocase
        $text_2 = "Encoding]::" ascii wide nocase
        $text_3 = "Text.Encoding" ascii wide nocase
        $run_1 = "IEX" fullword ascii wide nocase
        $run_2 = "Invoke\x2DExpression" ascii wide nocase
    condition:
        filesize >= 76 and filesize < 20MB and uint32(0) == 0x4c and
        uint32(4) == 0x21401 and uint32(16) == 0x46000000 and (uint32(20) & 0x20) != 0 and
        $shell and 2 of ($quiet_*) and $decode and 1 of ($text_*) and
        for any i in (1..#decode) : (
            1 of ($run_*) in (@decode[i]-768 .. @decode[i]+768)
        )
}

rule TrojanDownloader_WSH_PipelineExecution
{
    meta:
        description = "Shell automation launching a concealed or decoded network-to-expression pipeline"
        author = "PYAS Security"
        scope = "Windows script hosts, HTA and nested command wrappers"
        evidence = "The shell dispatch and network pipeline must be close, alongside concealment or additional decoding"
    strings:
        $com_1 = "WScript\x2EShell" ascii wide nocase
        $com_2 = "Shell.Application" ascii wide nocase
        $host_1 = ".Run(" ascii wide nocase
        $host_2 = ".Run " ascii wide nocase
        $host_3 = ".Exec(" ascii wide nocase
        $host_4 = ".ShellExecute" ascii wide nocase
        $interpreter = "powershell" ascii wide nocase
        $get_1 = "iwr " fullword ascii wide nocase
        $get_2 = "irm " fullword ascii wide nocase
        $get_3 = "Invoke-RestMethod " ascii wide nocase
        $get_4 = "Invoke\x2DWebRequest " ascii wide nocase
        $net_1 = "http://" ascii wide nocase
        $net_2 = "https://" ascii wide nocase
        $eval_1 = /\|[ \t]{0,6}iex\b/ ascii wide nocase
        $eval_2 = /\|[ \t]{0,6}invoke-expression\b/ ascii wide nocase
        $extra_1 = "FromBase64String" ascii wide nocase
        $extra_2 = "bypass" ascii wide nocase
        $extra_3 = "hidden" ascii wide nocase
        $extra_4 = " -nop" ascii wide nocase
        $extra_5 = " -w h" ascii wide nocase
        $extra_6 = " -w 1" ascii wide nocase
    condition:
        Script_Text_Reasonable and 1 of ($com_*) and 1 of ($host_*) and
        1 of ($extra_*) and 1 of ($net_*) and $interpreter and
        for any i in (1..#interpreter) : (
            1 of ($host_*) in (@interpreter[i]-100 .. @interpreter[i]) and
            1 of ($get_*) in (@interpreter[i] .. @interpreter[i]+950) and
            1 of ($eval_*) in (@interpreter[i] .. @interpreter[i]+1150)
        )
}

rule TrojanDownloader_Linux_TransientFetch
{
    meta:
        description = "Temporary staging with fallback transfer tools, immediate shell dispatch and cleanup or broad permissions"
        author = "PYAS Security"
        date = "2026-12-30"
    strings:
        $fetch0 = "\x77ge\x74" ascii wide nocase
        $fetch1 = "\x63ur\x6C" ascii wide nocase
        $fetch2 = "\x74ft\x70" ascii wide nocase
        $loc0 = "\x63d \x2Ftm\x70" ascii wide nocase
        $loc1 = "\x63d \x2Fva\x72/r\x75n" ascii wide nocase
        $loc2 = "\x63d \x2Fde\x76/s\x68m" ascii wide nocase
        $loc3 = "\x63d \x2Fva\x72/t\x6Dp" ascii wide nocase
        $loc4 = "\x63d \x2Fmn\x74" ascii wide nocase
        $url0 = "\x68tt\x70:/\x2F" ascii wide nocase
        $url1 = "\x68tt\x70s:\x2F/" ascii wide nocase
        $run0 = "\x73h " ascii wide nocase
        $run1 = "\x3B./" ascii wide nocase
        $run2 = "\x20./" ascii wide nocase
        $run3 = "\x26&.\x2F" ascii wide nocase
        $run4 = "\x62as\x68 " ascii wide nocase
        $clean0 = "\x72m \x2Drf\x20" ascii wide nocase
        $clean1 = "\x72m \x2Df " ascii wide nocase
        $clean2 = "\x72m \x2Dr " ascii wide nocase
        $perm0 = "\x63hm\x6Fd \x2Bx" ascii wide nocase
        $perm1 = "\x63hm\x6Fd \x3777" ascii wide nocase
        $perm2 = "\x63hm\x6Fd \x3755" ascii wide nocase
        $busy0 = "\x62us\x79bo\x78" ascii wide nocase
        $chain0 = "\x3Bcd\x20" ascii wide nocase
        $chain1 = "\x3B c\x64" ascii wide nocase
        $chain2 = "\x3Bwg\x65t" ascii wide nocase
        $chain3 = "\x3Bcu\x72l" ascii wide nocase
        $chain4 = "\x3Bch\x6Dod" ascii wide nocase
        $chain5 = "\x3Brm\x20" ascii wide nocase
        $chain6 = "\x3Bsh\x20" ascii wide nocase
        $chain7 = "\x3B./" ascii wide nocase
        $chain8 = "\x26& " ascii wide nocase
        $chain9 = "\x20&&" ascii wide nocase
        $chain10 = "\x3Bbu\x73yb\x6Fx" ascii wide nocase
        $chain11 = "\x3Bca\x74 " ascii wide nocase
        $chain12 = "\x3Btf\x74p" ascii wide nocase
        $chain13 = "\x3B w\x67et" ascii wide nocase
        $chain14 = "\x3B c\x75rl" ascii wide nocase
        $chain15 = "\x3B c\x68mo\x64" ascii wide nocase
        $chain16 = "\x3B r\x6D " ascii wide nocase
    condition:
        Script_Text_Reasonable and
        any of ($loc*) and any of ($url*) and any of ($run*) and any of ($chain*) and any of ($fetch*) and
        ((2 of ($fetch*) and any of ($perm*) and (any of ($clean*) or 2 of ($loc*))) or
         ($fetch0 and any of ($clean*) and ($busy0 or #fetch0 >= 3 or #clean0 >= 2) and any of ($perm*)))
}

rule TrojanDownloader_Linux_ShellPipeCleanup
{
    meta:
        description = "Interpreter retrieval in a temporary directory with destructive cleanup and direct pipeline or disposable stage"
        author = "PYAS Security"
        date = "2026-12-30"
    strings:
        $url0 = "\x68tt\x70:/\x2F" ascii wide nocase
        $url1 = "\x68tt\x70s:\x2F/" ascii wide nocase
        $sh0 = "\x23!/\x62in\x2Fsh" ascii wide nocase
        $sh1 = "\x23!/\x62in\x2Fba\x73h" ascii wide nocase
        $stage0 = "\x63d \x2Ftm\x70" ascii wide nocase
        $stage1 = "\x63d \x2Fva\x72/r\x75n" ascii wide nocase
        $stage2 = "\x63d \x2Fde\x76/s\x68m" ascii wide nocase
        $stage3 = "\x63d \x2Fva\x72/t\x6Dp" ascii wide nocase
        $get0 = "\x77ge\x74 " ascii wide nocase
        $get1 = "\x63ur\x6C " ascii wide nocase
        $pipe0 = "\x7C s\x68" ascii wide nocase
        $pipe1 = "\x5Esh" ascii wide nocase
        $pipe2 = "\x3Bsh\x20" ascii wide nocase
        $pipe3 = "\x3B s\x68 " ascii wide nocase
        $pipe4 = "\x26& \x73h " ascii wide nocase
        $pipe5 = "\x2Fbi\x6E/s\x68 " ascii wide nocase
        $clean0 = "\x72m \x2Drf\x20" ascii wide nocase
        $clean1 = "\x72m \x2Df " ascii wide nocase
        $special0 = "\x62us\x79bo\x78" ascii wide nocase
        $special1 = "\x2Fde\x76/s\x68m" ascii wide nocase
        $special2 = "\x63hm\x6Fd \x3777" ascii wide nocase
        $special3 = "\x6Bil\x6Cal\x6C " ascii wide nocase
        $special4 = "\x70ki\x6Cl " ascii wide nocase
        $special5 = "\x2Fpr\x6Fc/" ascii wide nocase
        $special6 = "\x74ft\x70 " ascii wide nocase
        $special7 = "\x2Fva\x72/r\x75n/" ascii wide nocase
        $special8 = "\x2Fde\x76/t\x63p/" ascii wide nocase
        $chain0 = "\x3Bcd\x20" ascii wide nocase
        $chain1 = "\x3B c\x64" ascii wide nocase
        $chain2 = "\x3Bwg\x65t" ascii wide nocase
        $chain3 = "\x3Bcu\x72l" ascii wide nocase
        $chain4 = "\x3Bch\x6Dod" ascii wide nocase
        $chain5 = "\x3Brm\x20" ascii wide nocase
        $chain6 = "\x3Bsh\x20" ascii wide nocase
        $chain7 = "\x3B./" ascii wide nocase
        $chain8 = "\x26& " ascii wide nocase
        $chain9 = "\x20&&" ascii wide nocase
        $chain10 = "\x3Bbu\x73yb\x6Fx" ascii wide nocase
        $chain11 = "\x3Bca\x74 " ascii wide nocase
        $chain12 = "\x3Btf\x74p" ascii wide nocase
        $chain13 = "\x3B w\x67et" ascii wide nocase
        $chain14 = "\x3B c\x75rl" ascii wide nocase
        $chain15 = "\x3B c\x68mo\x64" ascii wide nocase
        $chain16 = "\x3B r\x6D " ascii wide nocase
    condition:
        Script_Text_Reasonable and
        any of ($url*) and any of ($get*) and any of ($clean*) and any of ($pipe*) and any of ($chain*) and
        ((any of ($stage*) and (any of ($special*) or #get0 >= 3 or #clean0 >= 2)) or
         (any of ($sh*) and 2 of ($special*)))
}

rule Trojan_JS_AutomationCharDispatch
{
    meta:
        description = "Character-built JavaScript passed to runtime evaluation within a Windows automation script"
        author = "PYAS Security"
        date = "2026-12-30"
    strings:
        $com0 = "\x41ct\x69ve\x58Ob\x6Aec\x74" ascii wide nocase
        $com1 = "\x57Sc\x72ip\x74.S\x68el\x6C" ascii wide nocase
        $com2 = "\x57Sc\x72ip\x74.C\x72ea\x74eO\x62je\x63t" ascii wide nocase
        $code0 = "\x66ro\x6DCh\x61rC\x6Fde" ascii wide nocase
        $do0 = "\x65va\x6C(" ascii wide nocase
        $do1 = "\x65va\x6C (" ascii wide nocase
        $do2 = "\x6Eew\x20Fu\x6Ect\x69on\x28" ascii wide nocase
        $do3 = "\x6Eew\x20Fu\x6Ect\x69on\x20(" ascii wide nocase
        $decode0 = "\x63ha\x72Co\x64eA\x74" ascii wide nocase
        $decode1 = "\x2Esp\x6Cit\x28" ascii wide nocase
        $decode2 = "\x2Ere\x70la\x63e(" ascii wide nocase
        $decode3 = "\x2Ejo\x69n(" ascii wide nocase
        $decode4 = "\x75ne\x73ca\x70e(" ascii wide nocase
        $decode5 = "\x70ar\x73eI\x6Et(" ascii wide nocase
        $more0 = "\x57Sc\x72ip\x74" ascii wide nocase
        $more1 = "\x53cr\x69pt\x69ng\x2EFi\x6CeS\x79st\x65mO\x62je\x63t" ascii wide nocase
        $more2 = "\x58ML\x48TT\x50" ascii wide nocase
        $more3 = "\x41DO\x44B" ascii wide nocase
        $more4 = "\x57in\x48tt\x70" ascii wide nocase
        $more5 = "\x53he\x6Cl.\x41pp\x6Cic\x61ti\x6Fn" ascii wide nocase
        $more6 = "\x2ERu\x6E(" ascii wide nocase
        $more7 = "\x2EEx\x65c(" ascii wide nocase
        $os0 = "\x57Sc\x72ip\x74." ascii wide nocase
        $os1 = "\x57Sc\x72ip\x74[" ascii wide nocase
        $os2 = "\x57Sc\x72ip\x74 " ascii wide nocase
        $os3 = "\x53cr\x69pt\x69ng\x2EFi\x6CeS\x79st\x65mO\x62je\x63t" ascii wide nocase
        $os4 = "\x53ch\x65du\x6Ce.\x53er\x76ic\x65" ascii wide nocase
        $os5 = "\x73ch\x74as\x6Bs" ascii wide nocase
        $os6 = "\x53he\x6Cl.\x41pp\x6Cic\x61ti\x6Fn" ascii wide nocase
        $os7 = "\x41DO\x44B.\x53tr\x65am" ascii wide nocase
        $os8 = "\x25TE\x4DP%" ascii wide nocase
        $os9 = "\x70ow\x65rs\x68el\x6C" ascii wide nocase
        $os10 = "\x63md\x2Eex\x65" ascii wide nocase
    condition:
        Script_Text_Reasonable and
        any of ($os*) and any of ($com*) and $code0 and any of ($do*) and
        ((2 of ($decode*) and any of ($more*)) or (#code0 >= 12 and any of ($decode*)) or (#com0 >= 3 and any of ($decode*)))
}

rule Trojan_JS_WindowsObjectDecoder
{
    meta:
        description = "Repeated COM creation alongside a numeric decoder and a second-stage evaluator or file launcher"
        author = "PYAS Security"
        date = "2026-12-30"
    strings:
        $com0 = "\x41ct\x69ve\x58Ob\x6Aec\x74" ascii wide nocase
        $code0 = "\x66ro\x6DCh\x61rC\x6Fde" ascii wide nocase
        $transform0 = "\x63ha\x72Co\x64eA\x74" ascii wide nocase
        $transform1 = "\x2Esp\x6Cit\x28" ascii wide nocase
        $transform2 = "\x2Ere\x70la\x63e(" ascii wide nocase
        $transform3 = "\x2Ejo\x69n(" ascii wide nocase
        $transform4 = "\x70ar\x73eI\x6Et(" ascii wide nocase
        $transform5 = "\x75ne\x73ca\x70e(" ascii wide nocase
        $run0 = "\x2ERu\x6E(" ascii wide nocase
        $run1 = "\x2EEx\x65c(" ascii wide nocase
        $run2 = "\x2ESh\x65ll\x45xe\x63ut\x65(" ascii wide nocase
        $run3 = "\x2ESa\x76eT\x6FFi\x6Ce(" ascii wide nocase
        $run4 = "\x65va\x6C(" ascii wide nocase
        $run5 = "\x6Eew\x20Fu\x6Ect\x69on\x28" ascii wide nocase
        $run6 = "\x57Sc\x72ip\x74.Q\x75it" ascii wide nocase
        $create0 = "\x6Eew\x20Ac\x74iv\x65XO\x62je\x63t" ascii wide nocase
        $create1 = "\x6Eew\x20 A\x63ti\x76eX\x4Fbj\x65ct" ascii wide nocase
        $host0 = "\x57Sc\x72ip\x74" ascii wide nocase
        $host1 = "\x2Eex\x65" ascii wide nocase
        $host2 = "\x41DO\x44B" ascii wide nocase
        $host3 = "\x58ML\x48TT\x50" ascii wide nocase
        $host4 = "\x2Edl\x6C" ascii wide nocase
        $host5 = "\x2Evb\x73" ascii wide nocase
        $host6 = "\x53cr\x69pt\x69ng\x2EFi\x6CeS\x79st\x65mO\x62je\x63t" ascii wide nocase
        $host7 = "\x57in\x48tt\x70" ascii wide nocase
        $os0 = "\x57Sc\x72ip\x74." ascii wide nocase
        $os1 = "\x57Sc\x72ip\x74[" ascii wide nocase
        $os2 = "\x57Sc\x72ip\x74 " ascii wide nocase
        $os3 = "\x53cr\x69pt\x69ng\x2EFi\x6CeS\x79st\x65mO\x62je\x63t" ascii wide nocase
        $os4 = "\x53ch\x65du\x6Ce.\x53er\x76ic\x65" ascii wide nocase
        $os5 = "\x73ch\x74as\x6Bs" ascii wide nocase
        $os6 = "\x53he\x6Cl.\x41pp\x6Cic\x61ti\x6Fn" ascii wide nocase
        $os7 = "\x41DO\x44B.\x53tr\x65am" ascii wide nocase
        $os8 = "\x25TE\x4DP%" ascii wide nocase
        $os9 = "\x70ow\x65rs\x68el\x6C" ascii wide nocase
        $os10 = "\x63md\x2Eex\x65" ascii wide nocase
    condition:
        Script_Text_Reasonable and
        any of ($os*) and #com0 >= 2 and $code0 and any of ($create*) and any of ($run*) and any of ($host*) and
        (2 of ($transform*) or (#code0 >= 6 and any of ($transform*)))
}

rule Trojan_JS_SplitArithmeticEvaluator
{
    meta:
        description = "WSH decoder with string-table reconstruction, dynamic invocation and host-specific automation"
        author = "PYAS Security"
        date = "2026-12-30"
    strings:
        $eval0 = "\x65va\x6C(" ascii wide nocase
        $eval1 = "\x65va\x6C (" ascii wide nocase
        $eval2 = "\x6Eew\x20Fu\x6Ect\x69on\x28" ascii wide nocase
        $pieces0 = "\x2Esp\x6Cit\x28" ascii wide nocase
        $num0 = "\x66ro\x6DCh\x61rC\x6Fde" ascii wide nocase
        $num1 = "\x63ha\x72Co\x64eA\x74" ascii wide nocase
        $num2 = "\x70ar\x73eI\x6Et(" ascii wide nocase
        $num3 = "\x53tr\x69ng\x2Efr\x6FmC\x68ar\x43od\x65" ascii wide nocase
        $swap0 = "\x2Ere\x76er\x73e(" ascii wide nocase
        $swap1 = "\x2Ejo\x69n(" ascii wide nocase
        $swap2 = "\x2Ere\x70la\x63e(" ascii wide nocase
        $swap3 = "\x75ne\x73ca\x70e(" ascii wide nocase
        $swap4 = "\x64ec\x6Fde\x55RI\x43om\x70on\x65nt\x28" ascii wide nocase
        $host0 = "\x41ct\x69ve\x58Ob\x6Aec\x74" ascii wide nocase
        $host1 = "\x57Sc\x72ip\x74." ascii wide nocase
        $host2 = "\x2ESh\x65ll\x45xe\x63ut\x65(" ascii wide nocase
        $host3 = "\x53cr\x69pt\x69ng\x2EFi\x6CeS\x79st\x65mO\x62je\x63t" ascii wide nocase
        $host4 = "\x2ESa\x76eT\x6FFi\x6Ce(" ascii wide nocase
        $host5 = "\x4DSX\x4DL2\x2E" ascii wide nocase
        $host6 = "\x57Sc\x72ip\x74[" ascii wide nocase
        $file0 = "\x2Eex\x65" ascii wide nocase
        $file1 = "\x2Edl\x6C" ascii wide nocase
        $file2 = "\x2Evb\x73" ascii wide nocase
        $file3 = "\x2Esc\x72" ascii wide nocase
        $file4 = "\x2Eba\x74" ascii wide nocase
        $file5 = "\x2Ejs" ascii wide nocase
        $os0 = "\x57Sc\x72ip\x74." ascii wide nocase
        $os1 = "\x57Sc\x72ip\x74[" ascii wide nocase
        $os2 = "\x57Sc\x72ip\x74 " ascii wide nocase
        $os3 = "\x53cr\x69pt\x69ng\x2EFi\x6CeS\x79st\x65mO\x62je\x63t" ascii wide nocase
        $os4 = "\x53ch\x65du\x6Ce.\x53er\x76ic\x65" ascii wide nocase
        $os5 = "\x73ch\x74as\x6Bs" ascii wide nocase
        $os6 = "\x53he\x6Cl.\x41pp\x6Cic\x61ti\x6Fn" ascii wide nocase
        $os7 = "\x41DO\x44B.\x53tr\x65am" ascii wide nocase
        $os8 = "\x25TE\x4DP%" ascii wide nocase
        $os9 = "\x70ow\x65rs\x68el\x6C" ascii wide nocase
        $os10 = "\x63md\x2Eex\x65" ascii wide nocase
    condition:
        Script_Text_Reasonable and
        any of ($os*) and any of ($eval*) and $pieces0 and any of ($num*) and any of ($host*) and
        (2 of ($swap*) or (#pieces0 >= 3 and any of ($swap*)) or (2 of ($host*) and any of ($file*)))
}

rule Trojan_VBS_DecodedShellStage
{
    meta:
        description = "WSH character reconstruction with suppressed errors, hidden shell launch and secondary decoding"
        author = "PYAS Security"
        date = "2026-12-30"
    strings:
        $host0 = "\x57Sc\x72ip\x74.S\x68el\x6C" ascii wide nocase
        $create0 = "\x43re\x61te\x4Fbj\x65ct" ascii wide nocase
        $chr0 = "\x43hr\x28" ascii wide nocase
        $chr1 = "\x43hr\x57(" ascii wide nocase
        $chr2 = "\x43hr\x57 (" ascii wide nocase
        $chr3 = "\x43hr\x20(" ascii wide nocase
        $mask0 = "\x4Fn \x45rr\x6Fr \x52es\x75me\x20Ne\x78t" ascii wide nocase
        $run0 = "\x2ERu\x6E " ascii wide nocase
        $run1 = "\x2ERu\x6E(" ascii wide nocase
        $run2 = "\x2EEx\x65c(" ascii wide nocase
        $run3 = "\x53he\x6ClE\x78ec\x75te" ascii wide nocase
        $run4 = "\x76bH\x69de" ascii wide nocase
        $decode0 = "\x4Did\x28" ascii wide nocase
        $decode1 = "\x4Did\x20(" ascii wide nocase
        $decode2 = "\x45xe\x63ut\x65 " ascii wide nocase
        $decode3 = "\x45xe\x63ut\x65Gl\x6Fba\x6C" ascii wide nocase
        $decode4 = "\x53tr\x52ev\x65rs\x65(" ascii wide nocase
        $decode5 = "\x52ep\x6Cac\x65(" ascii wide nocase
        $decode6 = "\x43In\x74(" ascii wide nocase
        $decode7 = "\x53pl\x69t(" ascii wide nocase
        $stage0 = "\x2Eex\x65" ascii wide nocase
        $stage1 = "\x25TE\x4DP%" ascii wide nocase
        $stage2 = "\x70ow\x65rs\x68el\x6C" ascii wide nocase
        $stage3 = "\x63md\x2Eex\x65" ascii wide nocase
        $stage4 = "\x2Eba\x74" ascii wide nocase
        $stage5 = "\x2Evb\x73" ascii wide nocase
        $stage6 = "\x41pp\x44at\x61" ascii wide nocase
        $stage7 = "\x2Edl\x6C" ascii wide nocase
        $stage8 = "\x52ea\x64Al\x6C" ascii wide nocase
        $stage9 = "\x41DO\x44B" ascii wide nocase
        $stage10 = "\x2Eps\x31" ascii wide nocase
        $stage11 = "\x53cr\x69pt\x69ng\x2EFi\x6CeS\x79st\x65mO\x62je\x63t" ascii wide nocase
        $hide0 = "\x2C 0\x2C" ascii wide nocase
        $hide1 = "\x2C0," ascii wide nocase
        $hide2 = "\x76bH\x69de" ascii wide nocase
        $hide3 = "\x68id\x64en" ascii wide nocase
        $hide4 = "\x2C0:" ascii wide nocase
        $hide5 = "\x2C 0\x3A" ascii wide nocase
        $hide6 = "\x2C0)" ascii wide nocase
        $hide7 = "\x2C 0\x29" ascii wide nocase
        $dispatch = /\bExecute[ (]/ ascii wide nocase
    condition:
        Script_Text_Reasonable and
        (any of ($decode3, $decode4, $decode7, $chr1, $chr2) or
         #chr0 + #chr3 >= 12 or #decode5 >= 3 or $dispatch) and
        $host0 and $create0 and any of ($chr*) and any of ($run*) and any of ($hide*) and
        any of ($stage*) and ((#chr0 + #chr1 >= 15 and any of ($decode*)) or
        ($mask0 and 3 of ($decode*) and (#chr0 + #chr1 >= 3 or $chr1)))
}

rule TrojanDownloader_VBS_InMemoryResponse
{
    meta:
        description = "VBScript passes downloaded response content to a dynamic evaluator or a secondary hidden host"
        author = "PYAS Security"
        date = "2026-12-30"
    strings:
        $create0 = "\x43re\x61te\x4Fbj\x65ct" ascii wide nocase
        $create1 = "\x47et\x4Fbj\x65ct\x28" ascii wide nocase
        $http0 = "\x78ml\x68tt\x70" ascii wide nocase
        $http1 = "\x77in\x68tt\x70" ascii wide nocase
        $http2 = "\x2EOp\x65n \x22GE\x54\x22" ascii wide nocase
        $http3 = "\x2EOp\x65n(\x22GE\x54\x22" ascii wide nocase
        $reply0 = "\x52es\x70on\x73eT\x65xt" ascii wide nocase
        $reply1 = "\x52es\x70on\x73eB\x6Fdy" ascii wide nocase
        $run0 = "\x45xe\x63ut\x65Gl\x6Fba\x6C" ascii wide nocase
        $run1 = "\x45xe\x63ut\x65 " ascii wide nocase
        $run2 = "\x45va\x6C(" ascii wide nocase
        $run3 = "\x45xe\x63ut\x65(" ascii wide nocase
        $run4 = "\x2ERu\x6E " ascii wide nocase
        $run5 = "\x2ERu\x6E(" ascii wide nocase
        $link0 = "\x68tt\x70:/\x2F" ascii wide nocase
        $link1 = "\x68tt\x70s:\x2F/" ascii wide nocase
        $hide0 = "\x4Fn \x45rr\x6Fr \x52es\x75me\x20Ne\x78t" ascii wide nocase
        $hide1 = "\x43hr\x28" ascii wide nocase
        $hide2 = "\x2ESa\x76eT\x6FFi\x6Ce" ascii wide nocase
        $hide3 = "\x76bH\x69de" ascii wide nocase
        $hide4 = "\x57Sc\x72ip\x74.S\x68el\x6C" ascii wide nocase
        $hide5 = "\x53tr\x52ev\x65rs\x65" ascii wide nocase
        $hide6 = "\x53cr\x69pt\x69ng\x2EFi\x6CeS\x79st\x65mO\x62je\x63t" ascii wide nocase
        $hide7 = "\x25TE\x4DP%" ascii wide nocase
        $hide8 = "\x41DO\x44B.\x53tr\x65am" ascii wide nocase
        $hide9 = "\x4DSH\x54A" ascii wide nocase
        $hide10 = "\x70ow\x65rs\x68el\x6C" ascii wide nocase
        $invoke0 = "\x45xe\x63ut\x65(\x22" ascii wide nocase
        $invoke1 = "\x45xe\x63ut\x65 " ascii wide nocase
        $invoke2 = "\x45xe\x63ut\x65Gl\x6Fba\x6C " ascii wide nocase
        $invoke3 = "\x2ERu\x6E " ascii wide nocase
        $invoke4 = "\x2ERu\x6E(" ascii wide nocase
        $invoke5 = "\x45va\x6C(" ascii wide nocase
        $vb0 = "\x57Sc\x72ip\x74.S\x68el\x6C" ascii wide nocase
        $vb1 = "\x57Sc\x72ip\x74.N\x65tw\x6Frk" ascii wide nocase
        $vb2 = "\x4Fn \x45rr\x6Fr \x52es\x75me\x20Ne\x78t" ascii wide nocase
        $vb3 = "\x76bH\x69de" ascii wide nocase
        $vb4 = "\x57Sc\x72ip\x74.C\x72ea\x74eO\x62je\x63t" ascii wide nocase
        $vb5 = "\x57Sc\x72ip\x74.S\x6Cee\x70" ascii wide nocase
        $vb6 = "\x57Sc\x72ip\x74.Q\x75it" ascii wide nocase
        $vb7 = "\x57Sc\x72ip\x74.S\x63ri\x70tF\x75ll\x4Eam\x65" ascii wide nocase
    condition:
        Script_Text_Reasonable and
        any of ($vb*) and any of ($invoke*) and any of ($create*) and any of ($http*) and any of ($reply*) and any of ($link*) and
        ((any of ($run0,$run1,$run2,$run3) and any of ($hide*)) or (any of ($run*) and 3 of ($hide*)))
}

rule Trojan_PS_ConcealedNetworkEval
{
    meta:
        description = "Concealed PowerShell invocation with web content passed into an evaluator"
        author = "PYAS Security"
        date = "2026-12-30"
    strings:
        $ps0 = "\x70ow\x65rs\x68el\x6C" ascii wide nocase
        $ps1 = "\x70ws\x68.e\x78e" ascii wide nocase
        $hide0 = "\x2Dw \x68id\x64en" ascii wide nocase
        $hide1 = "\x2Dwi\x6Edo\x77st\x79le\x20hi\x64de\x6E" ascii wide nocase
        $hide2 = "\x2Dwi\x6Edo\x77 h\x69dd\x65n" ascii wide nocase
        $hide3 = "\x2Dwi\x6E h\x69dd\x65n" ascii wide nocase
        $hide4 = "\x2Dw \x68 " ascii wide nocase
        $hide5 = "\x20-w\x201 " ascii wide nocase
        $web0 = "\x44ow\x6Elo\x61dS\x74ri\x6Eg" ascii wide nocase
        $web1 = "\x2EDo\x77nl\x6Fad\x44at\x61" ascii wide nocase
        $web2 = "\x49nv\x6Fke\x2DWe\x62Re\x71ue\x73t" ascii wide nocase
        $web3 = "\x4Eet\x2EWe\x62Cl\x69en\x74" ascii wide nocase
        $web4 = "\x53ta\x72t-\x42it\x73Tr\x61ns\x66er" ascii wide nocase
        $web5 = "\x49nv\x6Fke\x2DRe\x73tM\x65th\x6Fd" ascii wide nocase
        $link0 = "\x68tt\x70:/\x2F" ascii wide nocase
        $link1 = "\x68tt\x70s:\x2F/" ascii wide nocase
        $do0 = "\x69ex\x20" ascii wide nocase
        $do1 = "\x69ex\x28" ascii wide nocase
        $do2 = "\x49nv\x6Fke\x2DEx\x70re\x73si\x6Fn" ascii wide nocase
        $do3 = "\x5Bsc\x72ip\x74bl\x6Fck\x5D::\x43re\x61te" ascii wide nocase
        $do4 = "\x3A:L\x6Fad\x28" ascii wide nocase
        $x0 = "\x2Dno\x70" ascii wide nocase
        $x1 = "\x2Dep\x20by\x70as\x73" ascii wide nocase
        $x2 = "\x65xe\x63ut\x69on\x70ol\x69cy\x20by\x70as\x73" ascii wide nocase
        $x3 = "\x2Dno\x6Ei" ascii wide nocase
        $x4 = "\x46ro\x6DBa\x73e6\x34St\x72in\x67" ascii wide nocase
        $x5 = "\x2ERe\x70la\x63e(" ascii wide nocase
        $x6 = "\x2Djo\x69n" ascii wide nocase
        $x7 = "\x5Bch\x61r]" ascii wide nocase
        $x8 = "\x2Dex\x65c \x62yp\x61ss" ascii wide nocase
        $x9 = "\x2EGe\x74St\x72in\x67(" ascii wide nocase
        $ctx0 = "\x20-w\x20hi\x64de\x6E -" ascii wide nocase
        $ctx1 = "\x20-w\x69n \x68id\x64en" ascii wide nocase
        $ctx2 = "\x20-w\x69nd\x6Fws\x74yl\x65 h\x69dd\x65n \x2D" ascii wide nocase
        $ctx3 = "\x20-w\x69nd\x6Fw \x68id\x64en" ascii wide nocase
        $ctx4 = "\x20-w\x20h " ascii wide nocase
        $ctx5 = "\x20-w\x201 " ascii wide nocase
        $ctx6 = "\x20-w\x69 h\x69dd\x65n" ascii wide nocase
        $ctx7 = "\x20-w\x69 h\x20" ascii wide nocase
        $ctx8 = "\x20-w\x69n \x68 " ascii wide nocase
    condition:
        Script_Text_Reasonable and
        any of ($ctx*) and any of ($ps*) and any of ($hide*) and any of ($web*) and any of ($link*) and any of ($do*) and any of ($x*) and
        for any of ($web*) : (
            for any i in (1..#) : (any of ($link*) in (@[i] - 8192..@[i] + 8192))
        ) and
        for any of ($web*) : (
            for any i in (1..#) : (any of ($do*) in (@[i] - 8192..@[i] + 8192))
        )
}

rule Trojan_LNK_CommandStager
{
    meta:
        description = "Shell link with chained interpreter retrieval and concealed launch or certificate decoding"
        author = "PYAS Security"
        date = "2026-12-30"
    strings:
        $ps0 = "\x70ow\x65rs\x68el\x6C" ascii wide nocase
        $ps1 = "\x70ws\x68.e\x78e" ascii wide nocase
        $ps2 = "\x6Dsh\x74a" ascii wide nocase
        $ps3 = "\x72un\x64ll\x332" ascii wide nocase
        $ps4 = "\x72eg\x73vr\x332" ascii wide nocase
        $ps5 = "\x77sc\x72ip\x74" ascii wide nocase
        $ps6 = "\x63sc\x72ip\x74" ascii wide nocase
        $host0 = "\x63md\x2Eex\x65" ascii wide nocase
        $host1 = "\x25co\x6Dsp\x65c%" ascii wide nocase
        $host2 = "\x63md\x20/c" ascii wide nocase
        $net0 = "\x68tt\x70:/\x2F" ascii wide nocase
        $net1 = "\x68tt\x70s:\x2F/" ascii wide nocase
        $download0 = "\x44ow\x6Elo\x61dF\x69le" ascii wide nocase
        $download1 = "\x44ow\x6Elo\x61dS\x74ri\x6Eg" ascii wide nocase
        $download2 = "\x63ur\x6C " ascii wide nocase
        $download3 = "\x77ge\x74 " ascii wide nocase
        $download4 = "\x62it\x73ad\x6Din" ascii wide nocase
        $download5 = "\x63er\x74ut\x69l" ascii wide nocase
        $download6 = "\x49nv\x6Fke\x2DWe\x62Re\x71ue\x73t" ascii wide nocase
        $download7 = "\x6Dsh\x74a" ascii wide nocase
        $download8 = "\x57eb\x43li\x65nt" ascii wide nocase
        $hide0 = "\x2Dwi\x6Edo\x77st\x79le\x20hi\x64de\x6E" ascii wide nocase
        $hide1 = "\x2Dw \x68id\x64en" ascii wide nocase
        $hide2 = "\x2Dno\x70" ascii wide nocase
        $hide3 = "\x2Den\x63 " ascii wide nocase
        $hide4 = "\x20-w\x20h " ascii wide nocase
        $hide5 = "\x2Fmi\x6E " ascii wide nocase
        $hide6 = "\x76bh\x69de" ascii wide nocase
        $hide7 = "\x62yp\x61ss" ascii wide nocase
        $hide8 = "\x2Dde\x63od\x65" ascii wide nocase
        $hide9 = "\x20-u\x72lc\x61ch\x65" ascii wide nocase
        $chain0 = "\x26& " ascii wide nocase
        $chain1 = "\x25te\x6Dp%" ascii wide nocase
        $chain2 = "\x25ap\x70da\x74a%" ascii wide nocase
        $chain3 = "\x2Ejs\x20" ascii wide nocase
        $chain4 = "\x2Evb\x73" ascii wide nocase
        $chain5 = "\x2Eps\x31" ascii wide nocase
        $chain6 = "\x2Eht\x61" ascii wide nocase
        $chain7 = "\x2Eba\x74" ascii wide nocase
        $chain8 = "\x2Edl\x6C" ascii wide nocase
    condition:
        Script_Text_Reasonable and
        uint32(0) == 0x4c and uint32(4) == 0x00021401 and any of ($net*) and
        any of ($download*) and any of ($hide*) and any of ($chain*) and
        (any of ($ps*) or (any of ($host*) and 2 of ($download*)))
}

rule Trojan_PS_NativeDelegateStage
{
    meta:
        description = "PowerShell memory loader combines native delegate lookup, allocation and byte reconstruction"
        author = "PYAS Security"
        date = "2026-12-30"
    strings:
        $lookup0 = "\x47et\x50ro\x63Ad\x64re\x73s" ascii wide nocase
        $lookup1 = "\x55ns\x61fe\x4Eat\x69ve\x4Det\x68od\x73" ascii wide nocase
        $lookup2 = "\x47et\x4Dod\x75le\x48an\x64le" ascii wide nocase
        $lookup3 = "\x44ll\x49mp\x6Frt" ascii wide nocase
        $memory0 = "\x56ir\x74ua\x6CAl\x6Coc" ascii wide nocase
        $memory1 = "\x56ir\x74ua\x6CPr\x6Fte\x63t" ascii wide nocase
        $memory2 = "\x4EtA\x6Clo\x63at\x65Vi\x72tu\x61lM\x65mo\x72y" ascii wide nocase
        $bridge0 = "\x47et\x44el\x65ga\x74eF\x6FrF\x75nc\x74io\x6EPo\x69nt\x65r" ascii wide nocase
        $bridge1 = "\x52un\x74im\x65.I\x6Ete\x72op\x53er\x76ic\x65s.\x4Dar\x73ha\x6C" ascii wide nocase
        $bridge2 = "\x4Dar\x73ha\x6C]:\x3ACo\x70y" ascii wide nocase
        $bridge3 = "\x43re\x61te\x54hr\x65ad" ascii wide nocase
        $bytes0 = "\x46ro\x6DBa\x73e6\x34St\x72in\x67" ascii wide nocase
        $bytes1 = "\x5BBy\x74e[\x5D" ascii wide nocase
        $bytes2 = "\x5BBy\x74e \x5D" ascii wide nocase
        $bytes3 = "\x44ow\x6Elo\x61dD\x61ta" ascii wide nocase
        $bytes4 = "\x4Dem\x6Fry\x53tr\x65am" ascii wide nocase
        $bytes5 = "\x30x3\x3000" ascii wide nocase
        $exe0 = "\x49nv\x6Fke\x28" ascii wide nocase
        $exe1 = "\x2EIn\x76ok\x65(" ascii wide nocase
        $exe2 = "\x53ta\x72t-\x53le\x65p" ascii wide nocase
        $exe3 = "\x57ai\x74Fo\x72Si\x6Egl\x65Ob\x6Aec\x74" ascii wide nocase
        $exe4 = "\x43re\x61te\x54hr\x65ad" ascii wide nocase
        $exe5 = "\x49nv\x6Fke\x2DEx\x70re\x73si\x6Fn" ascii wide nocase
        $lang0 = "\x5BSy\x73te\x6D." ascii wide nocase
        $lang1 = "\x4Eew\x2DOb\x6Aec\x74" ascii wide nocase
        $lang2 = "\x5BRu\x6Eti\x6De." ascii wide nocase
        $lang3 = "\x24en\x76:" ascii wide nocase
        $lang4 = "\x5BBy\x74e[\x5D" ascii wide nocase
        $lang5 = "\x5BIn\x74Pt\x72]" ascii wide nocase
        $ptr0 = "\x5BIn\x74Pt\x72]" ascii wide nocase
        $ptr1 = "\x5BUI\x6EtP\x74r]" ascii wide nocase
        $ptr2 = "\x5BSy\x73te\x6D.I\x6EtP\x74r]" ascii wide nocase
        $ptr3 = "\x5BSy\x73te\x6D.R\x75nt\x69me\x2EIn\x74er\x6FpS\x65rv\x69ce\x73.M\x61rs\x68al\x5D" ascii wide nocase
        $ptr4 = "\x5BRu\x6Eti\x6De.\x49nt\x65ro\x70Se\x72vi\x63es\x2EMa\x72sh\x61l]" ascii wide nocase
    condition:
        Script_Text_Reasonable and
        any of ($ptr*) and any of ($lookup*) and any of ($memory*) and any of ($bridge*) and any of ($bytes*) and any of ($exe*) and any of ($lang*)
}

rule Trojan_BAT_ConcealedStage
{
    meta:
        description = "Batch obfuscation or scripted download combined with concealed secondary interpreter"
        author = "PYAS Security"
        date = "2026-12-30"
    strings:
        $bat0 = "\x40ec\x68o" ascii wide nocase
        $bat1 = "\x73et\x6Coc\x61l" ascii wide nocase
        $bat2 = "\x25~d\x700" ascii wide nocase
        $bat3 = "\x25co\x6Dsp\x65c%" ascii wide nocase
        $bat4 = "\x63md\x2Eex\x65" ascii wide nocase
        $ps0 = "\x70ow\x65rs\x68el\x6C" ascii wide nocase
        $ps1 = "\x70ws\x68.e\x78e" ascii wide nocase
        $hide0 = "\x2Dwi\x6Edo\x77st\x79le\x20hi\x64de\x6E" ascii wide nocase
        $hide1 = "\x2Dw \x68id\x64en" ascii wide nocase
        $hide2 = "\x2Dwi\x6Edo\x77 h\x69dd\x65n" ascii wide nocase
        $hide3 = "\x2Dwi\x6E h\x69dd\x65n" ascii wide nocase
        $hide4 = "\x2Dw \x68 " ascii wide nocase
        $hide5 = "\x20-w\x201 " ascii wide nocase
        $mask0 = "\x64el\x61ye\x64ex\x70an\x73io\x6E" ascii wide nocase
        $mask1 = "\x3A~0,1" ascii wide nocase
        $mask2 = "\x25ra\x6Edo\x6D%" ascii wide nocase
        $mask3 = "\x67ot\x6F " ascii wide nocase
        $mask4 = "\x73et\x20/a\x20" ascii wide nocase
        $mask5 = "\x73et\x20/p\x20" ascii wide nocase
        $mask6 = "\x63hc\x70 " ascii wide nocase
        $mask7 = "\x25te\x6Dp%" ascii wide nocase
        $code0 = "\x46ro\x6DBa\x73e6\x34St\x72in\x67" ascii wide nocase
        $code1 = "\x2Den\x63od\x65dc\x6Fmm\x61nd" ascii wide nocase
        $code2 = "\x2Den\x63 " ascii wide nocase
        $code3 = "\x49nv\x6Fke\x2DEx\x70re\x73si\x6Fn" ascii wide nocase
        $code4 = "\x69ex\x28" ascii wide nocase
        $code5 = "\x69ex\x20" ascii wide nocase
        $code6 = "\x44ow\x6Elo\x61dS\x74ri\x6Eg" ascii wide nocase
        $code7 = "\x44ow\x6Elo\x61dF\x69le" ascii wide nocase
        $code8 = "\x20-j\x6Fin\x20" ascii wide nocase
        $code9 = "\x5Bch\x61r]" ascii wide nocase
        $code10 = "\x3A:l\x6Fad\x28" ascii wide nocase
        $code11 = "\x20-e\x20" ascii wide nocase
        $code12 = "\x2Eps\x31" ascii wide nocase
        $code13 = "\x20-e\x63 " ascii wide nocase
        $code14 = "\x2EDo\x77nl\x6Fad\x44at\x61" ascii wide nocase
        $stage0 = "\x2Dno\x70" ascii wide nocase
        $stage1 = "\x2Dep\x20by\x70as\x73" ascii wide nocase
        $stage2 = "\x2Dex\x65cu\x74io\x6Epo\x6Cic\x79 b\x79pa\x73s" ascii wide nocase
        $stage3 = "\x2Dno\x6Ei" ascii wide nocase
        $stage4 = "\x20-e\x78ec\x20by\x70as\x73" ascii wide nocase
        $stage5 = "\x73ta\x72t \x2Fmi\x6E" ascii wide nocase
        $stage6 = "\x3Enu\x6C" ascii wide nocase
        $ctx0 = "\x20-w\x20hi\x64de\x6E -" ascii wide nocase
        $ctx1 = "\x20-w\x69n \x68id\x64en" ascii wide nocase
        $ctx2 = "\x20-w\x69nd\x6Fws\x74yl\x65 h\x69dd\x65n \x2D" ascii wide nocase
        $ctx3 = "\x20-w\x69nd\x6Fw \x68id\x64en" ascii wide nocase
        $ctx4 = "\x20-w\x20h " ascii wide nocase
        $ctx5 = "\x20-w\x201 " ascii wide nocase
        $ctx6 = "\x20-w\x69 h\x69dd\x65n" ascii wide nocase
        $ctx7 = "\x20-w\x69 h\x20" ascii wide nocase
        $ctx8 = "\x20-w\x69n \x68 " ascii wide nocase
    condition:
        Script_Text_Reasonable and
        any of ($ctx*) and any of ($bat*) and any of ($ps*) and any of ($hide*) and any of ($code*) and any of ($stage*) and
        (2 of ($mask*) or (#mask1 >= 10) or (2 of ($code*) and any of ($mask*)))
}

rule TrojanDownloader_WSH_TemporaryFileDispatch
{
    meta:
        description = "Automation host saves a network response and launches a local staged binary"
        author = "PYAS Security"
        date = "2026-12-30"
    strings:
        $obj0 = "\x41ct\x69ve\x58Ob\x6Aec\x74" ascii wide nocase
        $obj1 = "\x43re\x61te\x4Fbj\x65ct" ascii wide nocase
        $obj2 = "\x47et\x4Fbj\x65ct\x28" ascii wide nocase
        $host0 = "\x57Sc\x72ip\x74.S\x68el\x6C" ascii wide nocase
        $host1 = "\x57Sc\x72ip\x74.C\x72ea\x74eO\x62je\x63t" ascii wide nocase
        $host2 = "\x57Sc\x72ip\x74.S\x63ri\x70tF\x75ll\x4Eam\x65" ascii wide nocase
        $host3 = "\x57Sc\x72ip\x74.Q\x75it" ascii wide nocase
        $host4 = "\x57Sc\x72ip\x74.S\x6Cee\x70" ascii wide nocase
        $host5 = "\x53cr\x69pt\x69ng\x2EFi\x6CeS\x79st\x65mO\x62je\x63t" ascii wide nocase
        $host6 = "\x53he\x6Cl.\x41pp\x6Cic\x61ti\x6Fn" ascii wide nocase
        $net0 = "\x57in\x48tt\x70.W\x69nH\x74tp\x52eq\x75es\x74" ascii wide nocase
        $net1 = "\x58ML\x48TT\x50" ascii wide nocase
        $net2 = "\x72es\x70on\x73eB\x6Fdy" ascii wide nocase
        $net3 = "\x72es\x70on\x73eT\x65xt" ascii wide nocase
        $net4 = "\x53er\x76er\x58ML\x48TT\x50" ascii wide nocase
        $net5 = "\x2Ese\x6Ed(\x29" ascii wide nocase
        $net6 = "\x2Ese\x6Ed(\x6Eul\x6C)" ascii wide nocase
        $bin0 = "\x2Eex\x65" ascii wide nocase
        $bin1 = "\x2Edl\x6C" ascii wide nocase
        $bin2 = "\x2Eps\x31" ascii wide nocase
        $bin3 = "\x2Evb\x73" ascii wide nocase
        $bin4 = "\x2Eba\x74" ascii wide nocase
        $bin5 = "\x2Esc\x72" ascii wide nocase
        $bin6 = "\x2Ejs" ascii wide nocase
        $bin7 = "\x2Eht\x61" ascii wide nocase
        $loc0 = "\x47et\x53pe\x63ia\x6CFo\x6Cde\x72" ascii wide nocase
        $loc1 = "\x25TE\x4DP%" ascii wide nocase
        $loc2 = "\x25TM\x50%" ascii wide nocase
        $loc3 = "\x25AP\x50DA\x54A%" ascii wide nocase
        $loc4 = "\x45xp\x61nd\x45nv\x69ro\x6Eme\x6EtS\x74ri\x6Egs" ascii wide nocase
        $loc5 = "\x47et\x54em\x70Na\x6De" ascii wide nocase
        $loc6 = "\x41pp\x44at\x61" ascii wide nocase
        $loc7 = "\x5C\x5CT\x65mp\x5C\x5C" ascii wide nocase
        $loc8 = "\x53pe\x63ia\x6CFo\x6Cde\x72s" ascii wide nocase
        $loc9 = "\x53ta\x72tU\x70" ascii wide nocase
        $file0 = "\x2ESa\x76eT\x6FFi\x6Ce" ascii wide nocase
        $file1 = "\x2EWr\x69te\x4Cin\x65" ascii wide nocase
        $file2 = "\x43re\x61te\x54ex\x74Fi\x6Ce" ascii wide nocase
        $file3 = "\x4Fpe\x6ETe\x78tF\x69le" ascii wide nocase
        $file4 = "\x2EWr\x69te\x28" ascii wide nocase
        $file5 = "\x2EWr\x69te\x20" ascii wide nocase
        $file6 = "\x2ESa\x76eT\x6FFi\x6Ce " ascii wide nocase
        $file7 = "\x41DO\x44B.\x53tr\x65am" ascii wide nocase
        $run0 = "\x2ERu\x6E(" ascii wide nocase
        $run1 = "\x2ERu\x6E " ascii wide nocase
        $run2 = "\x53he\x6ClE\x78ec\x75te" ascii wide nocase
        $run3 = "\x2EEx\x65c(" ascii wide nocase
        $run4 = "\x53he\x6Cl.\x52un" ascii wide nocase
        $run5 = "\x57Sc\x72ip\x74.S\x68el\x6C" ascii wide nocase
        $url0 = "\x68tt\x70:/\x2F" ascii wide nocase
        $url1 = "\x68tt\x70s:\x2F/" ascii wide nocase
        $hide0 = "\x76bH\x69de" ascii wide nocase
        $hide1 = "\x2C0," ascii wide nocase
        $hide2 = "\x2C 0\x2C" ascii wide nocase
        $hide3 = "\x2C 0\x29" ascii wide nocase
        $hide4 = "\x2C0)" ascii wide nocase
        $hide5 = "\x2Dw \x68id\x64en" ascii wide nocase
        $hide6 = "\x2Dwi\x6Edo\x77st\x79le\x20hi\x64de\x6E" ascii wide nocase
        $hide7 = "\x20-w\x20h " ascii wide nocase
        $hide8 = "\x20-w\x69n \x68id\x64en" ascii wide nocase
        $hide9 = "\x20-w\x69nd\x6Fw \x68id\x64en" ascii wide nocase
        $hide10 = "\x57in\x64ow\x53ta\x74e=\x22mi\x6Eim\x69ze\x22" ascii wide nocase
        $hide11 = "\x77in\x64ow\x2Ere\x73iz\x65To\x280" ascii wide nocase
        $hide12 = "\x53ho\x77Wi\x6Edo\x77" ascii wide nocase
        $decode0 = "\x46ro\x6DBa\x73e6\x34St\x72in\x67" ascii wide nocase
        $decode1 = "\x2EGe\x74St\x72in\x67(" ascii wide nocase
        $decode2 = "\x2Djo\x69n" ascii wide nocase
        $decode3 = "\x5Bch\x61r]" ascii wide nocase
        $decode4 = "\x2ERe\x70la\x63e(" ascii wide nocase
        $decode5 = "\x2ESp\x6Cit\x28" ascii wide nocase
        $decode6 = "\x53tr\x52ev\x65rs\x65(" ascii wide nocase
        $decode7 = "\x66ro\x6DCh\x61rC\x6Fde" ascii wide nocase
        $decode8 = "\x43hr\x57(" ascii wide nocase
        $decode9 = "\x43hr\x28" ascii wide nocase
        $decode10 = "\x63ha\x72Co\x64eA\x74" ascii wide nocase
        $decode11 = "\x75ne\x73ca\x70e(" ascii wide nocase
        $decode12 = "\x2Ere\x76er\x73e(" ascii wide nocase
    condition:
        Script_Text_Reasonable and
        any of ($obj*) and any of ($host*) and any of ($net*) and any of ($bin*) and any of ($loc*) and any of ($file*) and any of ($run*) and
        (2 of ($net*) and ($file0 or $file6 or $file7) and ($run0 or $run1 or $run2 or $run3) and (any of ($hide*) or any of ($decode*) or 2 of ($host*)) and (any of ($url*) or any of ($decode*)))
}

rule TrojanDropper_WSH_EncodedFileLaunch
{
    meta:
        description = "Script host reconstructs encoded binary material and launches a hidden secondary program from writable storage"
        author = "PYAS Security"
        date = "2026-12-30"
    strings:
        $obj0 = "\x41ct\x69ve\x58Ob\x6Aec\x74" ascii wide nocase
        $obj1 = "\x43re\x61te\x4Fbj\x65ct" ascii wide nocase
        $obj2 = "\x47et\x4Fbj\x65ct\x28" ascii wide nocase
        $host0 = "\x57Sc\x72ip\x74.S\x68el\x6C" ascii wide nocase
        $host1 = "\x57Sc\x72ip\x74.C\x72ea\x74eO\x62je\x63t" ascii wide nocase
        $host2 = "\x57Sc\x72ip\x74.S\x63ri\x70tF\x75ll\x4Eam\x65" ascii wide nocase
        $host3 = "\x57Sc\x72ip\x74.Q\x75it" ascii wide nocase
        $host4 = "\x57Sc\x72ip\x74.S\x6Cee\x70" ascii wide nocase
        $host5 = "\x53cr\x69pt\x69ng\x2EFi\x6CeS\x79st\x65mO\x62je\x63t" ascii wide nocase
        $host6 = "\x53he\x6Cl.\x41pp\x6Cic\x61ti\x6Fn" ascii wide nocase
        $bin0 = "\x2Eex\x65" ascii wide nocase
        $bin1 = "\x2Edl\x6C" ascii wide nocase
        $bin2 = "\x2Eps\x31" ascii wide nocase
        $bin3 = "\x2Evb\x73" ascii wide nocase
        $bin4 = "\x2Eba\x74" ascii wide nocase
        $bin5 = "\x2Esc\x72" ascii wide nocase
        $bin6 = "\x2Ejs" ascii wide nocase
        $bin7 = "\x2Eht\x61" ascii wide nocase
        $loc0 = "\x47et\x53pe\x63ia\x6CFo\x6Cde\x72" ascii wide nocase
        $loc1 = "\x25TE\x4DP%" ascii wide nocase
        $loc2 = "\x25TM\x50%" ascii wide nocase
        $loc3 = "\x25AP\x50DA\x54A%" ascii wide nocase
        $loc4 = "\x45xp\x61nd\x45nv\x69ro\x6Eme\x6EtS\x74ri\x6Egs" ascii wide nocase
        $loc5 = "\x47et\x54em\x70Na\x6De" ascii wide nocase
        $loc6 = "\x41pp\x44at\x61" ascii wide nocase
        $loc7 = "\x5C\x5CT\x65mp\x5C\x5C" ascii wide nocase
        $loc8 = "\x53pe\x63ia\x6CFo\x6Cde\x72s" ascii wide nocase
        $loc9 = "\x53ta\x72tU\x70" ascii wide nocase
        $file0 = "\x2ESa\x76eT\x6FFi\x6Ce" ascii wide nocase
        $file1 = "\x2EWr\x69te\x4Cin\x65" ascii wide nocase
        $file2 = "\x43re\x61te\x54ex\x74Fi\x6Ce" ascii wide nocase
        $file3 = "\x4Fpe\x6ETe\x78tF\x69le" ascii wide nocase
        $file4 = "\x2EWr\x69te\x28" ascii wide nocase
        $file5 = "\x2EWr\x69te\x20" ascii wide nocase
        $file6 = "\x2ESa\x76eT\x6FFi\x6Ce " ascii wide nocase
        $file7 = "\x41DO\x44B.\x53tr\x65am" ascii wide nocase
        $run0 = "\x2ERu\x6E(" ascii wide nocase
        $run1 = "\x2ERu\x6E " ascii wide nocase
        $run2 = "\x53he\x6ClE\x78ec\x75te" ascii wide nocase
        $run3 = "\x2EEx\x65c(" ascii wide nocase
        $run4 = "\x53he\x6Cl.\x52un" ascii wide nocase
        $run5 = "\x57Sc\x72ip\x74.S\x68el\x6C" ascii wide nocase
        $hide0 = "\x76bH\x69de" ascii wide nocase
        $hide1 = "\x2C0," ascii wide nocase
        $hide2 = "\x2C 0\x2C" ascii wide nocase
        $hide3 = "\x2C 0\x29" ascii wide nocase
        $hide4 = "\x2C0)" ascii wide nocase
        $hide5 = "\x2Dw \x68id\x64en" ascii wide nocase
        $hide6 = "\x2Dwi\x6Edo\x77st\x79le\x20hi\x64de\x6E" ascii wide nocase
        $hide7 = "\x20-w\x20h " ascii wide nocase
        $hide8 = "\x20-w\x69n \x68id\x64en" ascii wide nocase
        $hide9 = "\x20-w\x69nd\x6Fw \x68id\x64en" ascii wide nocase
        $hide10 = "\x57in\x64ow\x53ta\x74e=\x22mi\x6Eim\x69ze\x22" ascii wide nocase
        $hide11 = "\x77in\x64ow\x2Ere\x73iz\x65To\x280" ascii wide nocase
        $hide12 = "\x53ho\x77Wi\x6Edo\x77" ascii wide nocase
        $codec0 = "\x62in\x2Eba\x73e6\x34" ascii wide nocase
        $codec1 = "\x62in\x2Ehe\x78" ascii wide nocase
        $codec2 = "\x6Eod\x65Ty\x70ed\x56al\x75e" ascii wide nocase
        $codec3 = "\x46ro\x6DBa\x73e6\x34St\x72in\x67" ascii wide nocase
        $codec4 = "\x4Dic\x72os\x6Fft\x2EXM\x4CDO\x4D" ascii wide nocase
        $codec5 = "\x2EDa\x74aT\x79pe" ascii wide nocase
        $drop0 = "\x41DO\x44B.\x53tr\x65am" ascii wide nocase
        $drop1 = "\x2ESa\x76eT\x6FFi\x6Ce" ascii wide nocase
        $drop2 = "\x57ri\x74eA\x6ClB\x79te\x73" ascii wide nocase
        $drop3 = "\x2EWr\x69te\x54ex\x74" ascii wide nocase
        $drop4 = "\x43re\x61te\x54ex\x74Fi\x6Ce" ascii wide nocase
        $decode0 = "\x46ro\x6DBa\x73e6\x34St\x72in\x67" ascii wide nocase
        $decode1 = "\x2EGe\x74St\x72in\x67(" ascii wide nocase
        $decode2 = "\x2Djo\x69n" ascii wide nocase
        $decode3 = "\x5Bch\x61r]" ascii wide nocase
        $decode4 = "\x2ERe\x70la\x63e(" ascii wide nocase
        $decode5 = "\x2ESp\x6Cit\x28" ascii wide nocase
        $decode6 = "\x53tr\x52ev\x65rs\x65(" ascii wide nocase
        $decode7 = "\x66ro\x6DCh\x61rC\x6Fde" ascii wide nocase
        $decode8 = "\x43hr\x57(" ascii wide nocase
        $decode9 = "\x43hr\x28" ascii wide nocase
        $decode10 = "\x63ha\x72Co\x64eA\x74" ascii wide nocase
        $decode11 = "\x75ne\x73ca\x70e(" ascii wide nocase
        $decode12 = "\x2Ere\x76er\x73e(" ascii wide nocase
        $win0 = "\x57Sc\x72ip\x74.C\x72ea\x74eO\x62je\x63t" ascii wide nocase
        $win1 = "\x57Sc\x72ip\x74.S\x63ri\x70tF\x75ll\x4Eam\x65" ascii wide nocase
        $win2 = "\x57Sc\x72ip\x74.S\x6Cee\x70" ascii wide nocase
        $win3 = "\x57Sc\x72ip\x74.Q\x75it" ascii wide nocase
        $win4 = "\x57Sc\x72ip\x74.A\x72gu\x6Den\x74s" ascii wide nocase
        $win5 = "\x57Sc\x72ip\x74.S\x63ri\x70tN\x61me" ascii wide nocase
        $win6 = "\x57Sc\x72ip\x74.S\x68el\x6C.1" ascii wide nocase
        $win7 = "\x57Sc\x72ip\x74[" ascii wide nocase
        $win8 = "\x25CO\x4DSP\x45C%" ascii wide nocase
    condition:
        Script_Text_Reasonable and
        any of ($obj*) and any of ($host*) and any of ($bin*) and any of ($loc*) and any of ($file*) and any of ($run*) and any of ($codec*) and any of ($drop*) and
        (any of ($win*) and (2 of ($codec*) and any of ($hide*) and ($run0 or $run1 or $run2 or $run3) and (any of ($decode*) or 2 of ($drop*))))
}

rule Trojan_VBS_RebuiltDynamicStage
{
    meta:
        description = "VBScript rebuilds and dispatches hidden text with runtime execution and automation or nested decoding"
        author = "PYAS Security"
        date = "2026-12-30"
    strings:
        $chr0 = "\x43hr\x28" ascii wide nocase
        $chr1 = "\x43hr\x57(" ascii wide nocase
        $chr2 = "\x43hr\x20(" ascii wide nocase
        $chr3 = "\x43hr\x57 (" ascii wide nocase
        $mid0 = "\x4Did\x28" ascii wide nocase
        $mid1 = "\x52ep\x6Cac\x65(" ascii wide nocase
        $mid2 = "\x53tr\x52ev\x65rs\x65(" ascii wide nocase
        $mid3 = "\x53pl\x69t(" ascii wide nocase
        $mid4 = "\x43In\x74(" ascii wide nocase
        $mid5 = "\x41sc\x28" ascii wide nocase
        $mid6 = "\x58or\x20" ascii wide nocase
        $mid7 = "\x26H" ascii wide nocase
        $ev0 = "\x45xe\x63ut\x65Gl\x6Fba\x6C " ascii wide nocase
        $ev1 = "\x45xe\x63ut\x65 " ascii wide nocase
        $ev2 = "\x45xe\x63ut\x65(" ascii wide nocase
        $ev3 = "\x45va\x6C(" ascii wide nocase
        $env0 = "\x4Fn \x45rr\x6Fr \x52es\x75me\x20Ne\x78t" ascii wide nocase
        $env1 = "\x44im\x20" ascii wide nocase
        $env2 = "\x4Fpt\x69on\x20Ex\x70li\x63it" ascii wide nocase
        $env3 = "\x45nd\x20Fu\x6Ect\x69on" ascii wide nocase
        $env4 = "\x45nd\x20Su\x62" ascii wide nocase
        $host0 = "\x57Sc\x72ip\x74.S\x68el\x6C" ascii wide nocase
        $host1 = "\x57Sc\x72ip\x74.C\x72ea\x74eO\x62je\x63t" ascii wide nocase
        $host2 = "\x57Sc\x72ip\x74.S\x63ri\x70tF\x75ll\x4Eam\x65" ascii wide nocase
        $host3 = "\x57Sc\x72ip\x74.Q\x75it" ascii wide nocase
        $host4 = "\x57Sc\x72ip\x74.S\x6Cee\x70" ascii wide nocase
        $host5 = "\x53cr\x69pt\x69ng\x2EFi\x6CeS\x79st\x65mO\x62je\x63t" ascii wide nocase
        $host6 = "\x53he\x6Cl.\x41pp\x6Cic\x61ti\x6Fn" ascii wide nocase
        $ob0 = "\x41ct\x69ve\x58Ob\x6Aec\x74" ascii wide nocase
        $ob1 = "\x43re\x61te\x4Fbj\x65ct" ascii wide nocase
        $ob2 = "\x47et\x4Fbj\x65ct\x28" ascii wide nocase
        $low0 = "\x76bH\x69de" ascii wide nocase
        $low1 = "\x2ERu\x6E " ascii wide nocase
        $low2 = "\x2ERu\x6E(" ascii wide nocase
        $low3 = "\x2EEx\x65c(" ascii wide nocase
        $low4 = "\x2ESa\x76eT\x6FFi\x6Ce" ascii wide nocase
        $low5 = "\x47et\x53pe\x63ia\x6CFo\x6Cde\x72" ascii wide nocase
        $low6 = "\x2ERe\x61dA\x6Cl" ascii wide nocase
        $low7 = "\x47et\x4Fbj\x65ct\x28" ascii wide nocase
        $dispatch = /\bExecute[ (]/ ascii wide nocase
        $concat = "\x26 C\x68r(" ascii wide nocase
    condition:
        Script_Text_Reasonable and
        (any of ($ev0, $chr1, $chr3, $mid2, $mid6) or
         ($ev2 and ($mid3 or $low6 or ($mid5 and $low4) or ($low7 and #mid1 >= 2) or $dispatch)) or
         ($ev1 and ($dispatch or $mid3 or #mid1 >= 3 or #mid7 >= 12 or #concat >= 5)) or
         ($ev3 and (any of ($low0, $low1, $low2, $low3, $low4) or #chr0 >= 12))) and
        any of ($chr*) and any of ($mid*) and any of ($ev*) and any of ($env*) and any of ($ob*) and
        ((2 of ($mid*) and any of ($host*) and (any of ($low*) or #chr0 >= 20 or #chr1 >= 12)) or (3 of ($mid*) and #chr0 >= 40 and any of ($low*)))
}

rule Trojan_VBS_HiddenSecondaryScript
{
    meta:
        description = "Hidden Windows Script Host launch coupled with reconstructed interpreter text and current-script access"
        author = "PYAS Security"
        date = "2026-12-30"
    strings:
        $run0 = "\x2ERu\x6E(" ascii wide nocase
        $run1 = "\x2ERu\x6E " ascii wide nocase
        $run2 = "\x53he\x6ClE\x78ec\x75te" ascii wide nocase
        $run3 = "\x2EEx\x65c(" ascii wide nocase
        $run4 = "\x53he\x6Cl.\x52un" ascii wide nocase
        $run5 = "\x57Sc\x72ip\x74.S\x68el\x6C" ascii wide nocase
        $host0 = "\x57Sc\x72ip\x74.S\x68el\x6C" ascii wide nocase
        $obj0 = "\x41ct\x69ve\x58Ob\x6Aec\x74" ascii wide nocase
        $obj1 = "\x43re\x61te\x4Fbj\x65ct" ascii wide nocase
        $obj2 = "\x47et\x4Fbj\x65ct\x28" ascii wide nocase
        $mask0 = "\x76bH\x69de" ascii wide nocase
        $mask1 = "\x2C0," ascii wide nocase
        $mask2 = "\x2C 0\x2C" ascii wide nocase
        $mask3 = "\x2C 0\x29" ascii wide nocase
        $mask4 = "\x2C0)" ascii wide nocase
        $mask5 = "\x2Dw \x68id\x64en" ascii wide nocase
        $mask6 = "\x2Dwi\x6Edo\x77st\x79le\x20hi\x64de\x6E" ascii wide nocase
        $mask7 = "\x20-w\x20h " ascii wide nocase
        $mask8 = "\x20-w\x69n \x68id\x64en" ascii wide nocase
        $mask9 = "\x20-w\x69nd\x6Fw \x68id\x64en" ascii wide nocase
        $mask10 = "\x57in\x64ow\x53ta\x74e=\x22mi\x6Eim\x69ze\x22" ascii wide nocase
        $mask11 = "\x77in\x64ow\x2Ere\x73iz\x65To\x280" ascii wide nocase
        $mask12 = "\x53ho\x77Wi\x6Edo\x77" ascii wide nocase
        $data0 = "\x46ro\x6DBa\x73e6\x34St\x72in\x67" ascii wide nocase
        $data1 = "\x2EGe\x74St\x72in\x67(" ascii wide nocase
        $data2 = "\x2Djo\x69n" ascii wide nocase
        $data3 = "\x5Bch\x61r]" ascii wide nocase
        $data4 = "\x2ERe\x70la\x63e(" ascii wide nocase
        $data5 = "\x2ESp\x6Cit\x28" ascii wide nocase
        $data6 = "\x53tr\x52ev\x65rs\x65(" ascii wide nocase
        $data7 = "\x66ro\x6DCh\x61rC\x6Fde" ascii wide nocase
        $data8 = "\x43hr\x57(" ascii wide nocase
        $data9 = "\x43hr\x28" ascii wide nocase
        $data10 = "\x63ha\x72Co\x64eA\x74" ascii wide nocase
        $data11 = "\x75ne\x73ca\x70e(" ascii wide nocase
        $data12 = "\x2Ere\x76er\x73e(" ascii wide nocase
        $stage0 = "\x70ow\x65rs\x68el\x6C" ascii wide nocase
        $stage1 = "\x63md\x2Eex\x65" ascii wide nocase
        $stage2 = "\x6Dsh\x74a" ascii wide nocase
        $stage3 = "\x72un\x64ll\x332" ascii wide nocase
        $stage4 = "\x72eg\x73vr\x332" ascii wide nocase
        $stage5 = "\x77sc\x72ip\x74.e\x78e" ascii wide nocase
        $stage6 = "\x63sc\x72ip\x74.e\x78e" ascii wide nocase
        $stage7 = "\x73ch\x74as\x6Bs" ascii wide nocase
        $stage8 = "\x25CO\x4DSP\x45C%" ascii wide nocase
        $self0 = "\x57Sc\x72ip\x74.S\x63ri\x70tF\x75ll\x4Eam\x65" ascii wide nocase
        $self1 = "\x57Sc\x72ip\x74.S\x63ri\x70tN\x61me" ascii wide nocase
        $self2 = "\x2ERe\x61dA\x6Cl" ascii wide nocase
        $self3 = "\x4Fpe\x6ETe\x78tF\x69le" ascii wide nocase
        $self4 = "\x47et\x53pe\x63ia\x6CFo\x6Cde\x72" ascii wide nocase
        $self5 = "\x25TE\x4DP%" ascii wide nocase
        $self6 = "\x25AP\x50DA\x54A%" ascii wide nocase
        $self7 = "\x53cr\x69pt\x69ng\x2EFi\x6CeS\x79st\x65mO\x62je\x63t" ascii wide nocase
        $vb0 = "\x4Fn \x45rr\x6Fr \x52es\x75me\x20Ne\x78t" ascii wide nocase
        $vb1 = "\x76bH\x69de" ascii wide nocase
        $vb2 = "\x57Sc\x72ip\x74.S\x6Cee\x70" ascii wide nocase
        $vb3 = "\x57Sc\x72ip\x74.Q\x75it" ascii wide nocase
        $vb4 = "\x45nd\x20Su\x62" ascii wide nocase
        $vb5 = "\x45nd\x20Fu\x6Ect\x69on" ascii wide nocase
        $vb6 = "\x44im\x20" ascii wide nocase
        $dispatch = /\bExecute[ (]/ ascii wide nocase
    condition:
        Script_Text_Reasonable and
        (any of ($data0, $data1, $data2, $data3, $data4, $data5, $data6, $data7, $data8, $data10, $data11, $data12) or
         #data9 >= 12 or any of ($stage2, $stage3, $stage4, $stage7) or
         any of ($self3, $self4, $self5, $self6) or #stage0 >= 2 or $dispatch) and
        any of ($run*) and any of ($host*) and any of ($obj*) and any of ($mask*) and any of ($data*) and any of ($stage*) and any of ($self*) and any of ($vb*) and
        (any of ($run0,$run1,$run2,$run3) and (2 of ($data*) or 2 of ($self*) or 2 of ($vb*) or #data9 >= 6))
}

rule Trojan_HTA_ConcealedHost
{
    meta:
        description = "HTML application invokes a hidden command stage with concealment and decoding or remote retrieval"
        author = "PYAS Security"
        date = "2026-12-30"
    strings:
        $html0 = "\x3Csc\x72ip\x74" ascii wide nocase
        $w0 = "\x68ta\x3Aap\x70li\x63at\x69on" ascii wide nocase
        $w1 = "\x77in\x64ow\x2Ere\x73iz\x65To\x28" ascii wide nocase
        $w2 = "\x77in\x64ow\x2Emo\x76eT\x6F(" ascii wide nocase
        $w3 = "\x73el\x66.c\x6Cos\x65(" ascii wide nocase
        $w4 = "\x77in\x64ow\x2Ecl\x6Fse\x28" ascii wide nocase
        $w5 = "\x77in\x64ow\x73ta\x74e=" ascii wide nocase
        $w6 = "\x73ho\x77in\x74as\x6Bba\x72=" ascii wide nocase
        $obj0 = "\x41ct\x69ve\x58Ob\x6Aec\x74" ascii wide nocase
        $obj1 = "\x43re\x61te\x4Fbj\x65ct" ascii wide nocase
        $obj2 = "\x47et\x4Fbj\x65ct\x28" ascii wide nocase
        $exec0 = "\x2ERu\x6E(" ascii wide nocase
        $exec1 = "\x2ERu\x6E " ascii wide nocase
        $exec2 = "\x53he\x6ClE\x78ec\x75te" ascii wide nocase
        $exec3 = "\x2EEx\x65c(" ascii wide nocase
        $exec4 = "\x53he\x6Cl.\x52un" ascii wide nocase
        $exec5 = "\x57Sc\x72ip\x74.S\x68el\x6C" ascii wide nocase
        $stage0 = "\x70ow\x65rs\x68el\x6C" ascii wide nocase
        $stage1 = "\x63md\x2Eex\x65" ascii wide nocase
        $stage2 = "\x6Dsh\x74a" ascii wide nocase
        $stage3 = "\x72un\x64ll\x332" ascii wide nocase
        $stage4 = "\x72eg\x73vr\x332" ascii wide nocase
        $stage5 = "\x77sc\x72ip\x74.e\x78e" ascii wide nocase
        $stage6 = "\x63sc\x72ip\x74.e\x78e" ascii wide nocase
        $stage7 = "\x73ch\x74as\x6Bs" ascii wide nocase
        $stage8 = "\x25CO\x4DSP\x45C%" ascii wide nocase
        $hide0 = "\x76bH\x69de" ascii wide nocase
        $hide1 = "\x2C0," ascii wide nocase
        $hide2 = "\x2C 0\x2C" ascii wide nocase
        $hide3 = "\x2C 0\x29" ascii wide nocase
        $hide4 = "\x2C0)" ascii wide nocase
        $hide5 = "\x2Dw \x68id\x64en" ascii wide nocase
        $hide6 = "\x2Dwi\x6Edo\x77st\x79le\x20hi\x64de\x6E" ascii wide nocase
        $hide7 = "\x20-w\x20h " ascii wide nocase
        $hide8 = "\x20-w\x69n \x68id\x64en" ascii wide nocase
        $hide9 = "\x20-w\x69nd\x6Fw \x68id\x64en" ascii wide nocase
        $hide10 = "\x57in\x64ow\x53ta\x74e=\x22mi\x6Eim\x69ze\x22" ascii wide nocase
        $hide11 = "\x77in\x64ow\x2Ere\x73iz\x65To\x280" ascii wide nocase
        $hide12 = "\x53ho\x77Wi\x6Edo\x77" ascii wide nocase
        $url0 = "\x68tt\x70:/\x2F" ascii wide nocase
        $url1 = "\x68tt\x70s:\x2F/" ascii wide nocase
        $decode0 = "\x46ro\x6DBa\x73e6\x34St\x72in\x67" ascii wide nocase
        $decode1 = "\x2EGe\x74St\x72in\x67(" ascii wide nocase
        $decode2 = "\x2Djo\x69n" ascii wide nocase
        $decode3 = "\x5Bch\x61r]" ascii wide nocase
        $decode4 = "\x2ERe\x70la\x63e(" ascii wide nocase
        $decode5 = "\x2ESp\x6Cit\x28" ascii wide nocase
        $decode6 = "\x53tr\x52ev\x65rs\x65(" ascii wide nocase
        $decode7 = "\x66ro\x6DCh\x61rC\x6Fde" ascii wide nocase
        $decode8 = "\x43hr\x57(" ascii wide nocase
        $decode9 = "\x43hr\x28" ascii wide nocase
        $decode10 = "\x63ha\x72Co\x64eA\x74" ascii wide nocase
        $decode11 = "\x75ne\x73ca\x70e(" ascii wide nocase
        $decode12 = "\x2Ere\x76er\x73e(" ascii wide nocase
        $flag0 = "\x62yp\x61ss" ascii wide nocase
        $flag1 = "\x2Dno\x70" ascii wide nocase
        $flag2 = "\x2Den\x63 " ascii wide nocase
        $flag3 = "\x20-e\x20" ascii wide nocase
        $flag4 = "\x45xe\x63ut\x69on\x50ol\x69cy" ascii wide nocase
        $flag5 = "\x20-e\x78ec\x20" ascii wide nocase
        $flag6 = "\x20-e\x63 " ascii wide nocase
        $flag7 = "\x69ex\x20" ascii wide nocase
        $flag8 = "\x49nv\x6Fke\x2DEx\x70re\x73si\x6Fn" ascii wide nocase
        $flag9 = "\x44ow\x6Elo\x61dS\x74ri\x6Eg" ascii wide nocase
        $flag10 = "\x44ow\x6Elo\x61dF\x69le" ascii wide nocase
    condition:
        Script_Text_Reasonable and
        any of ($html*) and any of ($w*) and any of ($obj*) and any of ($exec*) and any of ($stage*) and any of ($hide*) and
        (any of ($exec0,$exec1,$exec2,$exec3) and (any of ($flag*) or (any of ($url*) and any of ($decode*)))) and
        for any of ($obj*) : (
            for any i in (1..#) : (any of ($exec*) in (@[i] - 6144..@[i] + 6144))
        )
}

rule Trojan_PS_CompressedDynamicEvaluation
{
    meta:
        description = "PowerShell converts a compressed byte stream to script text followed by dynamic evaluation or managed entry invocation"
        author = "PYAS Security"
        date = "2026-12-30"
    strings:
        $enc0 = "\x46ro\x6DBa\x73e6\x34St\x72in\x67" ascii wide nocase
        $enc1 = "\x5BBy\x74e[\x5D" ascii wide nocase
        $enc2 = "\x5Bby\x74e \x5D" ascii wide nocase
        $enc3 = "\x44ow\x6Elo\x61dD\x61ta" ascii wide nocase
        $zip0 = "\x47Zi\x70St\x72ea\x6D" ascii wide nocase
        $zip1 = "\x44ef\x6Cat\x65St\x72ea\x6D" ascii wide nocase
        $zip2 = "\x43om\x70re\x73si\x6FnM\x6Fde\x5D::\x44ec\x6Fmp\x72es\x73" ascii wide nocase
        $zip3 = "\x49O.\x43om\x70re\x73si\x6Fn" ascii wide nocase
        $stream0 = "\x4Dem\x6Fry\x53tr\x65am" ascii wide nocase
        $stream1 = "\x53tr\x65am\x52ea\x64er" ascii wide nocase
        $stream2 = "\x52ea\x64To\x45nd" ascii wide nocase
        $exec0 = "\x69ex\x20" ascii wide nocase
        $exec1 = "\x69ex\x28" ascii wide nocase
        $exec2 = "\x49nv\x6Fke\x2DEx\x70re\x73si\x6Fn" ascii wide nocase
        $exec3 = "\x5Bsc\x72ip\x74bl\x6Fck\x5D::\x43re\x61te" ascii wide nocase
        $exec4 = "\x3A:L\x6Fad\x28" ascii wide nocase
        $exec5 = "\x2EEn\x74ry\x50oi\x6Et" ascii wide nocase
        $lang0 = "\x4Eew\x2DOb\x6Aec\x74" ascii wide nocase
        $lang1 = "\x5BSy\x73te\x6D." ascii wide nocase
        $lang2 = "\x5BIO\x2E" ascii wide nocase
        $lang3 = "\x5BTe\x78t.\x45nc\x6Fdi\x6Eg]" ascii wide nocase
        $lang4 = "\x24en\x76:" ascii wide nocase
        $lang5 = "\x5BCo\x6Eve\x72t]" ascii wide nocase
        $call0 = "\x2EIn\x76ok\x65(" ascii wide nocase
        $call1 = "\x2EGe\x74St\x72in\x67(" ascii wide nocase
        $call2 = "\x2ERe\x61dT\x6FEn\x64(" ascii wide nocase
        $call3 = "\x2Djo\x69n" ascii wide nocase
        $call4 = "\x46ro\x6DBa\x73e6\x34St\x72in\x67(" ascii wide nocase
        $call5 = "\x47et\x2DVa\x72ia\x62le" ascii wide nocase
    condition:
        Script_Text_Reasonable and
        any of ($enc*) and any of ($zip*) and any of ($stream*) and any of ($exec*) and any of ($lang*) and any of ($call*) and
        ((2 of ($stream*) and 2 of ($lang*)) or (2 of ($zip*) and 2 of ($call*)))
}

rule Trojan_PS_TransformedEval
{
    meta:
        description = "Secondary evaluation of reconstructed data through byte encoding with dynamic command or concealed launch evidence"
        author = "PYAS Security"
        date = "2026-12-30"
    strings:
        $cast0 = "\x5BTe\x78t.\x45nc\x6Fdi\x6Eg]" ascii wide nocase
        $cast1 = "\x5BSy\x73te\x6D.T\x65xt\x2EEn\x63od\x69ng\x5D" ascii wide nocase
        $cast2 = "\x5BCo\x6Eve\x72t]" ascii wide nocase
        $cast3 = "\x5BSy\x73te\x6D.C\x6Fnv\x65rt\x5D" ascii wide nocase
        $cast4 = "\x5BBy\x74e[\x5D" ascii wide nocase
        $decode0 = "\x46ro\x6DBa\x73e6\x34St\x72in\x67(" ascii wide nocase
        $decode1 = "\x47et\x53tr\x69ng\x28" ascii wide nocase
        $decode2 = "\x47et\x42yt\x65s(" ascii wide nocase
        $run0 = "\x49nv\x6Fke\x2DEx\x70re\x73si\x6Fn " ascii wide nocase
        $run1 = "\x69ex\x28" ascii wide nocase
        $run2 = "\x69ex\x20" ascii wide nocase
        $run3 = "\x5BSc\x72ip\x74Bl\x6Fck\x5D::\x43re\x61te\x28" ascii wide nocase
        $run4 = "\x49nv\x6Fke\x2DEx\x70re\x73si\x6Fn(" ascii wide nocase
        $veil0 = "\x20-w\x20hi\x64de\x6E" ascii wide nocase
        $veil1 = "\x20-w\x69nd\x6Fws\x74yl\x65 h\x69dd\x65n" ascii wide nocase
        $veil2 = "\x20-n\x6Fp " ascii wide nocase
        $veil3 = "\x20-n\x6Fni\x20" ascii wide nocase
        $veil4 = "\x20by\x70as\x73 " ascii wide nocase
        $veil5 = "\x20-j\x6Fin\x20" ascii wide nocase
        $veil6 = "\x2ERe\x70la\x63e(" ascii wide nocase
        $veil7 = "\x20-b\x78or\x20" ascii wide nocase
        $veil8 = "\x5Bch\x61r]" ascii wide nocase
        $veil9 = "\x20-f\x20" ascii wide nocase
        $veil10 = "\x2ESp\x6Cit\x28" ascii wide nocase
        $obj0 = "\x24en\x76:" ascii wide nocase
        $obj1 = "\x4Eew\x2DOb\x6Aec\x74" ascii wide nocase
        $obj2 = "\x24PS\x48om\x65" ascii wide nocase
        $obj3 = "\x70ow\x65rs\x68el\x6C" ascii wide nocase
        $obj4 = "\x2EIn\x76ok\x65(" ascii wide nocase
        $obj5 = "\x53et\x2DAl\x69as" ascii wide nocase
        $obj6 = "\x53ta\x72t-\x50ro\x63es\x73" ascii wide nocase
        $obj7 = "\x5BSt\x72in\x67]:\x3AJo\x69n" ascii wide nocase
    condition:
        Script_Text_Reasonable and
        any of ($cast*) and any of ($decode*) and any of ($run*) and any of ($veil*) and any of ($obj*) and
        (2 of ($decode*) and 2 of ($veil*) and (2 of ($obj*) or 2 of ($cast*))) and
        for any of ($run*) : (
            for any i in (1..#) : (any of ($decode*) in (@[i] - 12288..@[i] + 12288))
        )
}

rule Trojan_LNK_StagedCommand
{
    meta:
        description = "Windows shortcut hands a network or decoded payload to a nested concealed interpreter"
        author = "PYAS Security"
        date = "2026-12-30"
    strings:
        $host0 = "\x63md\x2Eex\x65" ascii wide nocase
        $host1 = "\x25co\x6Dsp\x65c%" ascii wide nocase
        $host2 = "\x63md\x20/c" ascii wide nocase
        $host3 = "\x63md\x20/v" ascii wide nocase
        $ps0 = "\x70ow\x65rs\x68el\x6C" ascii wide nocase
        $ps1 = "\x70ws\x68.e\x78e" ascii wide nocase
        $ps2 = "\x6Dsh\x74a" ascii wide nocase
        $ps3 = "\x77sc\x72ip\x74.e\x78e" ascii wide nocase
        $ps4 = "\x63sc\x72ip\x74.e\x78e" ascii wide nocase
        $link0 = "\x68tt\x70:/\x2F" ascii wide nocase
        $link1 = "\x68tt\x70s:\x2F/" ascii wide nocase
        $flag0 = "\x2Den\x63 " ascii wide nocase
        $flag1 = "\x20-e\x20" ascii wide nocase
        $flag2 = "\x20-e\x63 " ascii wide nocase
        $flag3 = "\x20-e\x6Eco\x64ed\x63om\x6Dan\x64" ascii wide nocase
        $flag4 = "\x20-n\x6Fp" ascii wide nocase
        $flag5 = "\x20-n\x6Fni" ascii wide nocase
        $flag6 = "\x20-w\x20hi\x64de\x6E" ascii wide nocase
        $flag7 = "\x20-w\x69nd\x6Fws\x74yl\x65 h\x69dd\x65n" ascii wide nocase
        $flag8 = "\x20-e\x70 b\x79pa\x73s" ascii wide nocase
        $flag9 = "\x20-e\x78ec\x75ti\x6Fnp\x6Fli\x63y \x62yp\x61ss" ascii wide nocase
        $flag10 = "\x2Fmi\x6E " ascii wide nocase
        $flag11 = "\x20-w\x20h " ascii wide nocase
        $file0 = "\x25TE\x4DP%" ascii wide nocase
        $file1 = "\x25AP\x50DA\x54A%" ascii wide nocase
        $file2 = "\x2Evb\x73" ascii wide nocase
        $file3 = "\x2Eps\x31" ascii wide nocase
        $file4 = "\x2Eba\x74" ascii wide nocase
        $file5 = "\x2Ejs\x20" ascii wide nocase
        $file6 = "\x2Edl\x6C" ascii wide nocase
        $file7 = "\x2Eht\x61" ascii wide nocase
        $file8 = "\x2Eex\x65 " ascii wide nocase
        $file9 = "\x2Ezi\x70" ascii wide nocase
        $file10 = "\x25pu\x62li\x63%" ascii wide nocase
        $file11 = "\x25us\x65rp\x72of\x69le\x25" ascii wide nocase
        $fetch0 = "\x63ur\x6C " ascii wide nocase
        $fetch1 = "\x77ge\x74 " ascii wide nocase
        $fetch2 = "\x63er\x74ut\x69l" ascii wide nocase
        $fetch3 = "\x49nv\x6Fke\x2DWe\x62Re\x71ue\x73t" ascii wide nocase
        $fetch4 = "\x4Eet\x2EWe\x62Cl\x69en\x74" ascii wide nocase
        $fetch5 = "\x44ow\x6Elo\x61dF\x69le" ascii wide nocase
        $fetch6 = "\x53ta\x72t-\x42it\x73Tr\x61ns\x66er" ascii wide nocase
        $fetch7 = "\x62it\x73ad\x6Din" ascii wide nocase
        $fetch8 = "\x2EDo\x77nl\x6Fad\x53tr\x69ng" ascii wide nocase
        $fetch9 = "\x2EDo\x77nl\x6Fad\x44at\x61" ascii wide nocase
        $fetch10 = "\x6Dsh\x74a " ascii wide nocase
        $fetch11 = "\x20-u\x72i " ascii wide nocase
        $shell0 = "\x69ex\x20" ascii wide nocase
        $shell1 = "\x69ex\x28" ascii wide nocase
        $shell2 = "\x49nv\x6Fke\x2DEx\x70re\x73si\x6Fn" ascii wide nocase
        $shell3 = "\x46ro\x6DBa\x73e6\x34St\x72in\x67" ascii wide nocase
        $shell4 = "\x73he\x6Cle\x78ec\x75te" ascii wide nocase
        $shell5 = "\x72un\x64ll\x332" ascii wide nocase
        $shell6 = "\x72eg\x73vr\x332" ascii wide nocase
        $shell7 = "\x26& " ascii wide nocase
        $shell8 = "\x2ERu\x6E(" ascii wide nocase
    condition:
        Script_Text_Reasonable and
        any of ($ps*) and any of ($flag*) and
        (uint32(0)==0x4c and uint32(4)==0x21401 and ((any of ($link*) and any of ($fetch*) and (any of ($shell*) or (2 of ($flag*) and any of ($file*)))) or (any of ($host*) and 3 of ($flag*) and any of ($shell*) and any of ($file*))))
}

rule TrojanDownloader_Linux_DisposableProcess
{
    meta:
        description = "Unix shell retrieval followed by permission change, launch from temporary storage and process or file removal"
        author = "PYAS Security"
        date = "2026-12-30"
    strings:
        $get0 = "\x77ge\x74 " ascii wide nocase
        $get1 = "\x63ur\x6C " ascii wide nocase
        $temp0 = "\x2Ftm\x70/" ascii wide nocase
        $temp1 = "\x2Fva\x72/t\x6Dp" ascii wide nocase
        $temp2 = "\x2Fde\x76/s\x68m" ascii wide nocase
        $temp3 = "\x2Fva\x72/r\x75n" ascii wide nocase
        $temp4 = "\x2Ftm\x70;" ascii wide nocase
        $temp5 = "\x2Ftm\x70 " ascii wide nocase
        $temp6 = "\x2Ftm\x70\x0A" ascii wide nocase
        $remove0 = "\x72m \x2Drf\x20" ascii wide nocase
        $remove1 = "\x72m \x2Df " ascii wide nocase
        $remove2 = "\x6Bil\x6Cal\x6C " ascii wide nocase
        $remove3 = "\x70ki\x6Cl " ascii wide nocase
        $remove4 = "\x2Fpr\x6Fc/" ascii wide nocase
        $remove5 = "\x75nl\x69nk\x20" ascii wide nocase
        $remove6 = "\x72m \x2Dfr\x20" ascii wide nocase
        $exec0 = "\x63hm\x6Fd \x2Bx" ascii wide nocase
        $exec1 = "\x63hm\x6Fd \x3777" ascii wide nocase
        $exec2 = "\x63hm\x6Fd \x3755" ascii wide nocase
        $exec3 = "\x63hm\x6Fd \x2Brw\x78" ascii wide nocase
        $exec4 = "\x63hm\x6Fd \x3077\x37" ascii wide nocase
        $link0 = "\x68tt\x70:/\x2F" ascii wide nocase
        $link1 = "\x68tt\x70s:\x2F/" ascii wide nocase
        $run0 = "\x20./" ascii wide nocase
        $run1 = "\x3B./" ascii wide nocase
        $run2 = "\x20&&\x20./" ascii wide nocase
        $run3 = "\x3Bsh\x20" ascii wide nocase
        $run4 = "\x3B s\x68 " ascii wide nocase
        $run5 = "\x73h \x2Ftm\x70/" ascii wide nocase
        $run6 = "\x2Fbi\x6E/s\x68 " ascii wide nocase
        $run7 = "\x62as\x68 /\x74mp\x2F" ascii wide nocase
        $ev0 = "\x2Fde\x76/n\x75ll" ascii wide nocase
        $ev1 = "\x62us\x79bo\x78" ascii wide nocase
        $ev2 = "\x6Eoh\x75p " ascii wide nocase
        $ev3 = "\x32>&\x31" ascii wide nocase
        $ev4 = "\x74ft\x70 " ascii wide nocase
        $ev5 = "\x6Bil\x6C -\x39" ascii wide nocase
        $ev6 = "\x2Fpr\x6Fc/" ascii wide nocase
        $ev7 = "\x2Fde\x76/s\x68m" ascii wide nocase
        $ev8 = "\x2Fde\x76/w\x61tc\x68do\x67" ascii wide nocase
        $ev9 = "\x2Fva\x72/r\x75n" ascii wide nocase
        $ev10 = "\x2Fbi\x6E/b\x75sy\x62ox" ascii wide nocase
    condition:
        Script_Text_Reasonable and
        any of ($get*) and any of ($temp*) and any of ($remove*) and any of ($exec*) and any of ($link*) and any of ($run*) and
        (((2 of ($ev*) or 2 of ($remove*) or #get0 >= 3 or #get1 >= 3) and ($exec1 or $exec3 or 2 of ($get*) or $remove0)) or (#exec0 >= 3 and #get0 >= 3))
}

rule TrojanDownloader_Linux_ProcessPrune
{
    meta:
        description = "Shell script combines executable retrieval with cleanup targeting running processes in transient paths"
        author = "PYAS Security"
        date = "2026-12-30"
    strings:
        $get0 = "\x77ge\x74 " ascii wide nocase
        $get1 = "\x63ur\x6C " ascii wide nocase
        $get2 = "\x74ft\x70 " ascii wide nocase
        $get3 = "\x62us\x79bo\x78 w\x67et" ascii wide nocase
        $temp0 = "\x2Ftm\x70/" ascii wide nocase
        $temp1 = "\x2Fva\x72/t\x6Dp" ascii wide nocase
        $temp2 = "\x2Fde\x76/s\x68m" ascii wide nocase
        $temp3 = "\x2Fva\x72/r\x75n" ascii wide nocase
        $temp4 = "\x63d \x2Ftm\x70" ascii wide nocase
        $prune0 = "\x6Bil\x6C -\x39" ascii wide nocase
        $prune1 = "\x6Bil\x6Cal\x6C " ascii wide nocase
        $prune2 = "\x70ki\x6Cl " ascii wide nocase
        $prune3 = "\x2Fpr\x6Fc/" ascii wide nocase
        $prune4 = "\x70s \x61ux" ascii wide nocase
        $prune5 = "\x70s \x2Def" ascii wide nocase
        $link0 = "\x68tt\x70:/\x2F" ascii wide nocase
        $link1 = "\x68tt\x70s:\x2F/" ascii wide nocase
        $host0 = "\x23!/\x62in\x2F" ascii wide nocase
        $host1 = "\x23!/\x75sr\x2Fbi\x6E/" ascii wide nocase
        $host2 = "\x2Fbi\x6E/b\x75sy\x62ox" ascii wide nocase
        $host3 = "\x2Fbi\x6E/s\x68 " ascii wide nocase
        $host4 = "\x63hm\x6Fd " ascii wide nocase
        $host5 = "\x63ha\x74tr\x20" ascii wide nocase
        $exp0 = "\x63hm\x6Fd " ascii wide nocase
        $exp1 = "\x72m \x2Drf\x20" ascii wide nocase
        $exp2 = "\x72m \x2Df " ascii wide nocase
        $exp3 = "\x3B./" ascii wide nocase
        $exp4 = "\x20./" ascii wide nocase
        $exp5 = "\x2Esh\x20" ascii wide nocase
        $exp6 = "\x73h \x2F" ascii wide nocase
        $exp7 = "\x2Fde\x76/s\x68m" ascii wide nocase
        $exp8 = "\x62us\x79bo\x78" ascii wide nocase
        $body0 = "\x3Bki\x6Cl " ascii wide nocase
        $body1 = "\x3B k\x69ll\x20" ascii wide nocase
        $body2 = "\x3B r\x6D " ascii wide nocase
        $body3 = "\x3B c\x64 " ascii wide nocase
        $body4 = "\x3Bcd\x20" ascii wide nocase
        $body5 = "\x3Bch\x6Dod\x20" ascii wide nocase
        $body6 = "\x3B c\x68mo\x64 " ascii wide nocase
        $body7 = "\x3B./" ascii wide nocase
        $body8 = "\x3Bwg\x65t " ascii wide nocase
        $body9 = "\x3Bcu\x72l " ascii wide nocase
        $body10 = "\x2Fpr\x6Fc/\x24" ascii wide nocase
        $body11 = "\x2Fpr\x6Fc/\x5B" ascii wide nocase
        $body12 = "\x2Fpr\x6Fc/\x2A" ascii wide nocase
        $body13 = "\x2Fpr\x6Fc/\x31/" ascii wide nocase
        $body14 = "\x6Bil\x6C -\x39 $" ascii wide nocase
        $body15 = "\x2Fde\x76/s\x68m/" ascii wide nocase
    condition:
        Script_Text_Reasonable and
        any of ($get*) and any of ($temp*) and any of ($prune*) and any of ($link*) and any of ($host*) and any of ($exp*) and
        (any of ($body*) and ((2 of ($prune*) or 2 of ($get*) or #get0 >= 3 or #prune0 >= 2) and 2 of ($exp*)))
}

rule Trojan_JS_AutomationHiddenDecoder
{
    meta:
        description = "Windows automation hosts feed decoded character strings to dynamic execution or run a reconstructed secondary stage"
        author = "PYAS Security"
        date = "2026-12-30"
    strings:
        $host0 = "\x57Sc\x72ip\x74.S\x68el\x6C" ascii wide nocase
        $host1 = "\x57Sc\x72ip\x74.C\x72ea\x74eO\x62je\x63t" ascii wide nocase
        $host2 = "\x57Sc\x72ip\x74.S\x6Cee\x70" ascii wide nocase
        $host3 = "\x57Sc\x72ip\x74.Q\x75it" ascii wide nocase
        $host4 = "\x57Sc\x72ip\x74.S\x63ri\x70tF\x75ll\x4Eam\x65" ascii wide nocase
        $host5 = "\x57Sc\x72ip\x74.A\x72gu\x6Den\x74s" ascii wide nocase
        $host6 = "\x57Sc\x72ip\x74.S\x63ri\x70tN\x61me" ascii wide nocase
        $host7 = "\x57Sc\x72ip\x74.N\x65tw\x6Frk" ascii wide nocase
        $com0 = "\x41ct\x69ve\x58Ob\x6Aec\x74" ascii wide nocase
        $fs0 = "\x53cr\x69pt\x69ng\x2EFi\x6CeS\x79st\x65mO\x62je\x63t" ascii wide nocase
        $fs1 = "\x41DO\x44B.\x53tr\x65am" ascii wide nocase
        $fs2 = "\x58ML\x48TT\x50" ascii wide nocase
        $fs3 = "\x47et\x53pe\x63ia\x6CFo\x6Cde\x72(" ascii wide nocase
        $fs4 = "\x2Ere\x73po\x6Ese\x42od\x79" ascii wide nocase
        $fs5 = "\x25TE\x4DP%" ascii wide nocase
        $fs6 = "\x57in\x48tt\x70" ascii wide nocase
        $fs7 = "\x2ESa\x76eT\x6FFi\x6Ce" ascii wide nocase
        $fs8 = "\x2EEx\x70an\x64En\x76ir\x6Fnm\x65nt\x53tr\x69ng\x73" ascii wide nocase
        $fs9 = "\x57Sc\x72ip\x74.S\x6Cee\x70" ascii wide nocase
        $fs10 = "\x43re\x61te\x54ex\x74Fi\x6Ce" ascii wide nocase
        $call0 = "\x2ERu\x6E(" ascii wide nocase
        $call1 = "\x2ERu\x6E " ascii wide nocase
        $call2 = "\x53he\x6ClE\x78ec\x75te" ascii wide nocase
        $call3 = "\x2EEx\x65c(" ascii wide nocase
        $call4 = "\x2EEx\x65c " ascii wide nocase
        $call5 = "\x2EEx\x65cu\x74e(" ascii wide nocase
        $num0 = "\x66ro\x6DCh\x61rC\x6Fde\x28" ascii wide nocase
        $num1 = "\x63ha\x72Co\x64eA\x74(" ascii wide nocase
        $num2 = "\x75ne\x73ca\x70e(" ascii wide nocase
        $num3 = "\x70ar\x73eI\x6Et(" ascii wide nocase
        $num4 = "\x2Esp\x6Cit\x28" ascii wide nocase
        $num5 = "\x2Ere\x70la\x63e(" ascii wide nocase
        $num6 = "\x2Ejo\x69n(" ascii wide nocase
        $num7 = "\x2Ere\x76er\x73e(" ascii wide nocase
        $exe0 = "\x65va\x6C(" ascii wide nocase
        $exe1 = "\x65va\x6C (" ascii wide nocase
        $exe2 = "\x6Eew\x20Fu\x6Ect\x69on\x28" ascii wide nocase
        $exe3 = "\x6Eew\x20Fu\x6Ect\x69on\x20(" ascii wide nocase
        $use0 = "\x2Eex\x65" ascii wide nocase
        $use1 = "\x2Edl\x6C" ascii wide nocase
        $use2 = "\x2Evb\x73" ascii wide nocase
        $use3 = "\x2Eht\x61" ascii wide nocase
        $use4 = "\x2Eba\x74" ascii wide nocase
        $use5 = "\x2Eps\x31" ascii wide nocase
        $use6 = "\x2Esc\x72" ascii wide nocase
        $use7 = "\x2Ejs\x20" ascii wide nocase
        $use8 = "\x2Eln\x6B" ascii wide nocase
        $use9 = "\x2Ejs\x65" ascii wide nocase
        $use10 = "\x2Evb\x65" ascii wide nocase
        $use11 = "\x2Ecm\x64" ascii wide nocase
        $use12 = "\x2Ezi\x70" ascii wide nocase
        $ob0 = "\x53tr\x69ng\x2Efr\x6FmC\x68ar\x43od\x65" ascii wide nocase
        $ob1 = "\x53tr\x69ng\x5B" ascii wide nocase
        $ob2 = "\x70ar\x73eI\x6Et(" ascii wide nocase
        $ob3 = "\x63ha\x72Co\x64eA\x74(" ascii wide nocase
        $ob4 = "\x75ne\x73ca\x70e(" ascii wide nocase
        $ob5 = "\x64ec\x6Fde\x55RI\x43om\x70on\x65nt\x28" ascii wide nocase
    condition:
        Script_Text_Reasonable and
        $com0 and (any of ($host1,$host2,$host3,$host4,$host5,$host6,$host7) or #host0 >= 3) and any of ($ob*) and ($ob0 or $ob1 or any of ($exe*)) and
        ((any of ($exe*) and 2 of ($num*) and (any of ($fs*) or any of ($call*) or 2 of ($host*))) or
         (any of ($call*) and 2 of ($fs*) and any of ($use*) and any of ($num*)))
}

rule Trojan_VBS_ReassembledInterpreter
{
    meta:
        description = "Repeated VB character conversion paired with hidden interpreter execution and a second transformation"
        author = "PYAS Security"
        date = "2026-12-30"
    strings:
        $w0 = "\x57Sc\x72ip\x74.S\x68el\x6C" ascii wide nocase
        $w1 = "\x57Sc\x72ip\x74.C\x72ea\x74eO\x62je\x63t" ascii wide nocase
        $w2 = "\x57Sc\x72ip\x74.S\x6Cee\x70" ascii wide nocase
        $w3 = "\x57Sc\x72ip\x74.Q\x75it" ascii wide nocase
        $w4 = "\x57Sc\x72ip\x74.S\x63ri\x70tF\x75ll\x4Eam\x65" ascii wide nocase
        $w5 = "\x57Sc\x72ip\x74.A\x72gu\x6Den\x74s" ascii wide nocase
        $w6 = "\x57Sc\x72ip\x74.S\x63ri\x70tN\x61me" ascii wide nocase
        $w7 = "\x57Sc\x72ip\x74.N\x65tw\x6Frk" ascii wide nocase
        $obj0 = "\x41ct\x69ve\x58Ob\x6Aec\x74" ascii wide nocase
        $obj1 = "\x43re\x61te\x4Fbj\x65ct\x28" ascii wide nocase
        $chr0 = "\x43hr\x28" ascii wide nocase
        $chr1 = "\x43hr\x57(" ascii wide nocase
        $chr2 = "\x43hr\x20(" ascii wide nocase
        $chr3 = "\x43hr\x57 (" ascii wide nocase
        $apply0 = "\x2ERu\x6E(" ascii wide nocase
        $apply1 = "\x2ERu\x6E " ascii wide nocase
        $apply2 = "\x53he\x6ClE\x78ec\x75te" ascii wide nocase
        $apply3 = "\x2EEx\x65c(" ascii wide nocase
        $apply4 = "\x2EEx\x65c " ascii wide nocase
        $apply5 = "\x2EEx\x65cu\x74e(" ascii wide nocase
        $stage0 = "\x70ow\x65rs\x68el\x6C" ascii wide nocase
        $stage1 = "\x63md\x2Eex\x65" ascii wide nocase
        $stage2 = "\x6Dsh\x74a" ascii wide nocase
        $stage3 = "\x72eg\x73vr\x332" ascii wide nocase
        $stage4 = "\x72un\x64ll\x332" ascii wide nocase
        $stage5 = "\x77sc\x72ip\x74.e\x78e" ascii wide nocase
        $stage6 = "\x63sc\x72ip\x74.e\x78e" ascii wide nocase
        $stage7 = "\x25co\x6Dsp\x65c%" ascii wide nocase
        $stage8 = "\x73ch\x74as\x6Bs" ascii wide nocase
        $quiet0 = "\x76bh\x69de" ascii wide nocase
        $quiet1 = "\x2C0,\x66al\x73e" ascii wide nocase
        $quiet2 = "\x2C 0\x2C F\x61ls\x65" ascii wide nocase
        $quiet3 = "\x2C0,\x74ru\x65" ascii wide nocase
        $quiet4 = "\x2C 0\x2C T\x72ue" ascii wide nocase
        $quiet5 = "\x2C0)" ascii wide nocase
        $quiet6 = "\x2C 0\x29" ascii wide nocase
        $quiet7 = "\x2Dw \x68id\x64en" ascii wide nocase
        $quiet8 = "\x20-w\x20h " ascii wide nocase
        $quiet9 = "\x20-w\x69n \x68id\x64en" ascii wide nocase
        $quiet10 = "\x20-w\x69nd\x6Fws\x74yl\x65 h\x69dd\x65n" ascii wide nocase
        $quiet11 = "\x20-w\x69nd\x6Fw \x68id\x64en" ascii wide nocase
        $quiet12 = "\x20-w\x69nd\x6Fws\x74yl\x65 h\x20" ascii wide nocase
        $quiet13 = "\x20-w\x69nd\x6Fws\x74yl\x65 1" ascii wide nocase
        $quiet14 = "\x20-w\x201 " ascii wide nocase
        $quiet15 = "\x20-w\x69 h\x69dd\x65n" ascii wide nocase
        $quiet16 = "\x20-w\x20hi\x64" ascii wide nocase
        $convert0 = "\x53tr\x52ev\x65rs\x65(" ascii wide nocase
        $convert1 = "\x52ep\x6Cac\x65(" ascii wide nocase
        $convert2 = "\x53pl\x69t(" ascii wide nocase
        $convert3 = "\x58or\x20" ascii wide nocase
        $convert4 = "\x4Did\x28" ascii wide nocase
        $convert5 = "\x43In\x74(" ascii wide nocase
        $convert6 = "\x43Ln\x67(" ascii wide nocase
        $convert7 = "\x41sc\x28" ascii wide nocase
        $convert8 = "\x4Aoi\x6E(" ascii wide nocase
        $convert9 = "\x26H" ascii wide nocase
        $convert10 = "\x45xe\x63ut\x65 " ascii wide nocase
        $convert11 = "\x45xe\x63ut\x65Gl\x6Fba\x6C " ascii wide nocase
        $convert12 = "\x45va\x6C(" ascii wide nocase
        $vb0 = "\x4Fn \x45rr\x6Fr \x52es\x75me\x20Ne\x78t" ascii wide nocase
        $vb1 = "\x44im\x20" ascii wide nocase
        $vb2 = "\x45nd\x20Fu\x6Ect\x69on" ascii wide nocase
        $vb3 = "\x45nd\x20Su\x62" ascii wide nocase
        $vb4 = "\x57Sc\x72ip\x74.S\x6Cee\x70" ascii wide nocase
        $vb5 = "\x47et\x53pe\x63ia\x6CFo\x6Cde\x72" ascii wide nocase
        $vb6 = "\x45xp\x61nd\x45nv\x69ro\x6Eme\x6EtS\x74ri\x6Egs" ascii wide nocase
        $vb7 = "\x2ERe\x61dA\x6Cl" ascii wide nocase
        $vb8 = "\x4Fpe\x6ETe\x78tF\x69le" ascii wide nocase
        $dispatch = /\bExecute[ (]/ ascii wide nocase
    condition:
        Script_Text_Reasonable and
        (any of ($chr1, $chr3, $convert0, $convert2, $convert3, $convert11) or
         #chr0 + #chr2 >= 12 or #convert1 >= 3 or $dispatch) and
        any of ($w*) and any of ($obj*) and any of ($apply*) and any of ($vb*) and any of ($convert*) and
        ((#chr0 + #chr1 + #chr2 + #chr3 >= 12 and (any of ($quiet*) or any of ($stage*))) or
         (3 of ($convert*) and #chr0 + #chr1 + #chr2 + #chr3 >= 4 and any of ($stage*) and any of ($quiet*)))
}

rule Trojan_VBS_IntegerTextInterpreter
{
    meta:
        description = "VB runtime dispatch after extensive numeric character assembly and a scripted automation context"
        author = "PYAS Security"
        date = "2026-12-30"
    strings:
        $chr0 = "\x43hr\x28" ascii wide nocase
        $chr1 = "\x43hr\x57(" ascii wide nocase
        $chr2 = "\x43hr\x20(" ascii wide nocase
        $chr3 = "\x43hr\x57 (" ascii wide nocase
        $dynamic0 = "\x45xe\x63ut\x65 " ascii wide nocase
        $dynamic1 = "\x45xe\x63ut\x65Gl\x6Fba\x6C " ascii wide nocase
        $dynamic2 = "\x45xe\x63ut\x65(" ascii wide nocase
        $dynamic3 = "\x45va\x6C(" ascii wide nocase
        $dynamic4 = "\x45xe\x63ut\x65Gl\x6Fba\x6C(" ascii wide nocase
        $obj0 = "\x41ct\x69ve\x58Ob\x6Aec\x74" ascii wide nocase
        $obj1 = "\x43re\x61te\x4Fbj\x65ct\x28" ascii wide nocase
        $ctx0 = "\x57Sc\x72ip\x74.S\x68el\x6C" ascii wide nocase
        $ctx1 = "\x57Sc\x72ip\x74.C\x72ea\x74eO\x62je\x63t" ascii wide nocase
        $ctx2 = "\x57Sc\x72ip\x74.S\x6Cee\x70" ascii wide nocase
        $ctx3 = "\x57Sc\x72ip\x74.Q\x75it" ascii wide nocase
        $ctx4 = "\x57Sc\x72ip\x74.S\x63ri\x70tF\x75ll\x4Eam\x65" ascii wide nocase
        $ctx5 = "\x57Sc\x72ip\x74.A\x72gu\x6Den\x74s" ascii wide nocase
        $ctx6 = "\x57Sc\x72ip\x74.S\x63ri\x70tN\x61me" ascii wide nocase
        $ctx7 = "\x57Sc\x72ip\x74.N\x65tw\x6Frk" ascii wide nocase
        $vb0 = "\x4Fn \x45rr\x6Fr \x52es\x75me\x20Ne\x78t" ascii wide nocase
        $vb1 = "\x44im\x20" ascii wide nocase
        $vb2 = "\x45nd\x20Fu\x6Ect\x69on" ascii wide nocase
        $vb3 = "\x45nd\x20Su\x62" ascii wide nocase
        $vb4 = "\x45nd\x20If" ascii wide nocase
        $vb5 = "\x53et\x20" ascii wide nocase
        $vb6 = "\x57Sc\x72ip\x74.S\x6Cee\x70" ascii wide nocase
        $vb7 = "\x57Sc\x72ip\x74.Q\x75it" ascii wide nocase
        $nums0 = "\x26H" ascii wide nocase
        $nums1 = "\x20& " ascii wide nocase
        $nums2 = "\x43In\x74(" ascii wide nocase
        $nums3 = "\x43By\x74e(" ascii wide nocase
        $nums4 = "\x43Ln\x67(" ascii wide nocase
        $nums5 = "\x58or\x20" ascii wide nocase
        $nums6 = "\x2B C\x68r" ascii wide nocase
        $nums7 = "\x2BCh\x72" ascii wide nocase
        $nums8 = "\x53tr\x52ev\x65rs\x65(" ascii wide nocase
        $nums9 = "\x4Did\x28" ascii wide nocase
        $nums10 = "\x53pl\x69t(" ascii wide nocase
        $nums11 = "\x52ep\x6Cac\x65(" ascii wide nocase
        $nums12 = "\x41sc\x28" ascii wide nocase
        $hide0 = "\x76bh\x69de" ascii wide nocase
        $hide1 = "\x2C0,\x66al\x73e" ascii wide nocase
        $hide2 = "\x2C 0\x2C F\x61ls\x65" ascii wide nocase
        $hide3 = "\x2C0,\x74ru\x65" ascii wide nocase
        $hide4 = "\x2C 0\x2C T\x72ue" ascii wide nocase
        $hide5 = "\x2C0)" ascii wide nocase
        $hide6 = "\x2C 0\x29" ascii wide nocase
        $hide7 = "\x2Dw \x68id\x64en" ascii wide nocase
        $hide8 = "\x20-w\x20h " ascii wide nocase
        $hide9 = "\x20-w\x69n \x68id\x64en" ascii wide nocase
        $hide10 = "\x20-w\x69nd\x6Fws\x74yl\x65 h\x69dd\x65n" ascii wide nocase
        $hide11 = "\x20-w\x69nd\x6Fw \x68id\x64en" ascii wide nocase
        $hide12 = "\x20-w\x69nd\x6Fws\x74yl\x65 h\x20" ascii wide nocase
        $hide13 = "\x20-w\x69nd\x6Fws\x74yl\x65 1" ascii wide nocase
        $hide14 = "\x20-w\x201 " ascii wide nocase
        $hide15 = "\x20-w\x69 h\x69dd\x65n" ascii wide nocase
        $hide16 = "\x20-w\x20hi\x64" ascii wide nocase
    condition:
        Script_Text_Reasonable and
        any of ($dynamic*) and any of ($vb*) and
        (((#chr0 + #chr1 + #chr2 + #chr3) >= 32 and 2 of ($nums*) and (any of ($obj*) or any of ($ctx*))) or
         (#chr0 + #chr1 + #chr2 + #chr3 >= 60 and 3 of ($nums*) and ($dynamic1 or $dynamic4 or any of ($hide*))))
}

rule Trojan_VBS_TransientPersistence
{
    meta:
        description = "WSH startup launch from a writable staging area with self-copy, run registration or secondary hidden interpreter"
        author = "PYAS Security"
        date = "2026-12-30"
    strings:
        $shell0 = "\x57Sc\x72ip\x74.S\x68el\x6C" ascii wide nocase
        $obj0 = "\x41ct\x69ve\x58Ob\x6Aec\x74" ascii wide nocase
        $obj1 = "\x43re\x61te\x4Fbj\x65ct\x28" ascii wide nocase
        $user0 = "\x47et\x53pe\x63ia\x6CFo\x6Cde\x72(2" ascii wide nocase
        $user1 = "\x25TE\x4DP%" ascii wide nocase
        $user2 = "\x25AP\x50DA\x54A%" ascii wide nocase
        $user3 = "\x25TM\x50%" ascii wide nocase
        $user4 = "\x25LO\x43AL\x41PP\x44AT\x41%" ascii wide nocase
        $user5 = "\x45xp\x61nd\x45nv\x69ro\x6Eme\x6EtS\x74ri\x6Egs" ascii wide nocase
        $user6 = "\x47et\x54em\x70Na\x6De" ascii wide nocase
        $user7 = "\x2ESp\x65ci\x61lF\x6Fld\x65rs" ascii wide nocase
        $user8 = "\x41pp\x44at\x61" ascii wide nocase
        $user9 = "\x5CTe\x6Dp\x5C" ascii wide nocase
        $copy0 = "\x43op\x79Fi\x6Ce" ascii wide nocase
        $copy1 = "\x2ECo\x70y " ascii wide nocase
        $copy2 = "\x2ECo\x70y(" ascii wide nocase
        $copy3 = "\x43re\x61te\x54ex\x74Fi\x6Ce" ascii wide nocase
        $copy4 = "\x4Fpe\x6ETe\x78tF\x69le" ascii wide nocase
        $copy5 = "\x2ERe\x67Wr\x69te" ascii wide nocase
        $copy6 = "\x2ESa\x76eT\x6FFi\x6Ce" ascii wide nocase
        $self0 = "\x57Sc\x72ip\x74.S\x63ri\x70tF\x75ll\x4Eam\x65" ascii wide nocase
        $self1 = "\x57Sc\x72ip\x74.S\x63ri\x70tN\x61me" ascii wide nocase
        $self2 = "\x57Sc\x72ip\x74.A\x72gu\x6Den\x74s(\x30)" ascii wide nocase
        $dest0 = "\x5CCu\x72re\x6EtV\x65rs\x69on\x5CRu\x6E" ascii wide nocase
        $dest1 = "\x5CPr\x6Fgr\x61ms\x5CSt\x61rt\x75p" ascii wide nocase
        $dest2 = "\x53pe\x63ia\x6CFo\x6Cde\x72s(\x22St\x61rt\x75p\x22" ascii wide nocase
        $dest3 = "\x5CSt\x61rt\x20Me\x6Eu\x5C\x50ro\x67ra\x6Ds\x5C\x53ta\x72tu\x70" ascii wide nocase
        $dest4 = "\x73ch\x74as\x6Bs \x2Fcr\x65at\x65" ascii wide nocase
        $script0 = "\x2Evb\x73" ascii wide nocase
        $script1 = "\x2Ejs" ascii wide nocase
        $script2 = "\x2Eba\x74" ascii wide nocase
        $script3 = "\x2Eps\x31" ascii wide nocase
        $script4 = "\x2Eex\x65" ascii wide nocase
        $script5 = "\x2Eht\x61" ascii wide nocase
        $quiet0 = "\x76bh\x69de" ascii wide nocase
        $quiet1 = "\x2C0,\x66al\x73e" ascii wide nocase
        $quiet2 = "\x2C 0\x2C F\x61ls\x65" ascii wide nocase
        $quiet3 = "\x2C0,\x74ru\x65" ascii wide nocase
        $quiet4 = "\x2C 0\x2C T\x72ue" ascii wide nocase
        $quiet5 = "\x2C0)" ascii wide nocase
        $quiet6 = "\x2C 0\x29" ascii wide nocase
        $quiet7 = "\x2Dw \x68id\x64en" ascii wide nocase
        $quiet8 = "\x20-w\x20h " ascii wide nocase
        $quiet9 = "\x20-w\x69n \x68id\x64en" ascii wide nocase
        $quiet10 = "\x20-w\x69nd\x6Fws\x74yl\x65 h\x69dd\x65n" ascii wide nocase
        $quiet11 = "\x20-w\x69nd\x6Fw \x68id\x64en" ascii wide nocase
        $quiet12 = "\x20-w\x69nd\x6Fws\x74yl\x65 h\x20" ascii wide nocase
        $quiet13 = "\x20-w\x69nd\x6Fws\x74yl\x65 1" ascii wide nocase
        $quiet14 = "\x20-w\x201 " ascii wide nocase
        $quiet15 = "\x20-w\x69 h\x69dd\x65n" ascii wide nocase
        $quiet16 = "\x20-w\x20hi\x64" ascii wide nocase
        $stage0 = "\x70ow\x65rs\x68el\x6C" ascii wide nocase
        $stage1 = "\x63md\x2Eex\x65" ascii wide nocase
        $stage2 = "\x6Dsh\x74a" ascii wide nocase
        $stage3 = "\x72eg\x73vr\x332" ascii wide nocase
        $stage4 = "\x72un\x64ll\x332" ascii wide nocase
        $stage5 = "\x77sc\x72ip\x74.e\x78e" ascii wide nocase
        $stage6 = "\x63sc\x72ip\x74.e\x78e" ascii wide nocase
        $stage7 = "\x25co\x6Dsp\x65c%" ascii wide nocase
        $stage8 = "\x73ch\x74as\x6Bs" ascii wide nocase
        $ob0 = "\x2Djo\x69n" ascii wide nocase
        $ob1 = "\x20-b\x78or\x20" ascii wide nocase
        $ob2 = "\x5Bch\x61r]" ascii wide nocase
        $ob3 = "\x63ha\x72co\x64ea\x74(" ascii wide nocase
        $ob4 = "\x66ro\x6Dch\x61rc\x6Fde\x28" ascii wide nocase
        $ob5 = "\x63hr\x28" ascii wide nocase
        $ob6 = "\x63hr\x77(" ascii wide nocase
        $ob7 = "\x72ep\x6Cac\x65(" ascii wide nocase
        $ob8 = "\x20-s\x70li\x74 " ascii wide nocase
        $ob9 = "\x20-r\x65pl\x61ce\x20" ascii wide nocase
        $ob10 = "\x73tr\x72ev\x65rs\x65(" ascii wide nocase
        $ob11 = "\x2Ere\x76er\x73e(" ascii wide nocase
        $ob12 = "\x2Df " ascii wide nocase
        $ob13 = "\x47et\x2DVa\x72ia\x62le" ascii wide nocase
        $ob14 = "\x20-a\x73 [" ascii wide nocase
        $ob15 = "\x53ub\x73tr\x69ng\x28" ascii wide nocase
        $ob16 = "\x2ETo\x43ha\x72Ar\x72ay" ascii wide nocase
        $run0 = "\x2ERu\x6E(" ascii wide nocase
        $run1 = "\x2ERu\x6E " ascii wide nocase
        $run2 = "\x53he\x6ClE\x78ec\x75te" ascii wide nocase
        $run3 = "\x2EEx\x65c(" ascii wide nocase
        $run4 = "\x2EEx\x65c " ascii wide nocase
        $run5 = "\x2EEx\x65cu\x74e(" ascii wide nocase
        $dispatch = /\bExecute[ (]/ ascii wide nocase
    condition:
        Script_Text_Reasonable and
        (any of ($dest*) or any of ($ob0, $ob1, $ob2, $ob3, $ob4, $ob6, $ob8, $ob9, $ob10, $ob11, $ob12, $ob13, $ob14, $ob16) or
         #ob5 >= 12 or $copy5 or $copy6 or $dispatch) and
        $shell0 and any of ($obj*) and any of ($user*) and any of ($copy*) and any of ($self*) and any of ($script*) and
        ((any of ($dest*) and (any of ($quiet*) or any of ($ob*))) or (any of ($quiet*) and any of ($run*) and 2 of ($stage*) and 2 of ($ob*)))
}

rule Trojan_PS_IndirectByteEvaluation
{
    meta:
        description = "Encoded PowerShell converted to executable text with a hidden host, dynamic dispatch and layered transformation"
        author = "PYAS Security"
        date = "2026-12-30"
    strings:
        $cast0 = "\x46ro\x6DBa\x73e6\x34St\x72in\x67" ascii wide nocase
        $cast1 = "\x42as\x6564\x53tr\x69ng" ascii wide nocase
        $cast2 = "\x2EGe\x74St\x72in\x67(" ascii wide nocase
        $cast3 = "\x5D::\x47et\x53tr\x69ng\x28" ascii wide nocase
        $cast4 = "\x54ex\x74.E\x6Eco\x64in\x67" ascii wide nocase
        $run0 = "\x69ex\x20" ascii wide nocase
        $run1 = "\x69ex\x28" ascii wide nocase
        $run2 = "\x69nv\x6Fke\x2Dex\x70re\x73si\x6Fn" ascii wide nocase
        $run3 = "\x26([\x73cr\x69pt\x62lo\x63k]" ascii wide nocase
        $run4 = "\x5Bsc\x72ip\x74bl\x6Fck\x5D::\x63re\x61te" ascii wide nocase
        $ob0 = "\x2Djo\x69n" ascii wide nocase
        $ob1 = "\x20-b\x78or\x20" ascii wide nocase
        $ob2 = "\x5Bch\x61r]" ascii wide nocase
        $ob3 = "\x63ha\x72co\x64ea\x74(" ascii wide nocase
        $ob4 = "\x66ro\x6Dch\x61rc\x6Fde\x28" ascii wide nocase
        $ob5 = "\x63hr\x28" ascii wide nocase
        $ob6 = "\x63hr\x77(" ascii wide nocase
        $ob7 = "\x72ep\x6Cac\x65(" ascii wide nocase
        $ob8 = "\x20-s\x70li\x74 " ascii wide nocase
        $ob9 = "\x20-r\x65pl\x61ce\x20" ascii wide nocase
        $ob10 = "\x73tr\x72ev\x65rs\x65(" ascii wide nocase
        $ob11 = "\x2Ere\x76er\x73e(" ascii wide nocase
        $ob12 = "\x2Df " ascii wide nocase
        $ob13 = "\x47et\x2DVa\x72ia\x62le" ascii wide nocase
        $ob14 = "\x20-a\x73 [" ascii wide nocase
        $ob15 = "\x53ub\x73tr\x69ng\x28" ascii wide nocase
        $ob16 = "\x2ETo\x43ha\x72Ar\x72ay" ascii wide nocase
        $host0 = "\x50ow\x65rS\x68el\x6C" ascii wide nocase
        $host1 = "\x4Eew\x2DOb\x6Aec\x74" ascii wide nocase
        $host2 = "\x5BSy\x73te\x6D." ascii wide nocase
        $host3 = "\x24en\x76:" ascii wide nocase
        $host4 = "\x5BBy\x74e[\x5D" ascii wide nocase
        $host5 = "\x5BCo\x6Eve\x72t]" ascii wide nocase
        $hide0 = "\x76bh\x69de" ascii wide nocase
        $hide1 = "\x2C0,\x66al\x73e" ascii wide nocase
        $hide2 = "\x2C 0\x2C F\x61ls\x65" ascii wide nocase
        $hide3 = "\x2C0,\x74ru\x65" ascii wide nocase
        $hide4 = "\x2C 0\x2C T\x72ue" ascii wide nocase
        $hide5 = "\x2C0)" ascii wide nocase
        $hide6 = "\x2C 0\x29" ascii wide nocase
        $hide7 = "\x2Dw \x68id\x64en" ascii wide nocase
        $hide8 = "\x20-w\x20h " ascii wide nocase
        $hide9 = "\x20-w\x69n \x68id\x64en" ascii wide nocase
        $hide10 = "\x20-w\x69nd\x6Fws\x74yl\x65 h\x69dd\x65n" ascii wide nocase
        $hide11 = "\x20-w\x69nd\x6Fw \x68id\x64en" ascii wide nocase
        $hide12 = "\x20-w\x69nd\x6Fws\x74yl\x65 h\x20" ascii wide nocase
        $hide13 = "\x20-w\x69nd\x6Fws\x74yl\x65 1" ascii wide nocase
        $hide14 = "\x20-w\x201 " ascii wide nocase
        $hide15 = "\x20-w\x69 h\x69dd\x65n" ascii wide nocase
        $hide16 = "\x20-w\x20hi\x64" ascii wide nocase
        $cloak0 = "\x20-n\x6Fp" ascii wide nocase
        $cloak1 = "\x20-e\x78ec\x75ti\x6Fnp\x6Fli\x63y \x62yp\x61ss" ascii wide nocase
        $cloak2 = "\x20-e\x70 b\x79pa\x73s" ascii wide nocase
        $cloak3 = "\x20-n\x6Fni" ascii wide nocase
        $cloak4 = "\x20-n\x6Fpr\x6Ff" ascii wide nocase
        $cloak5 = "\x20-e\x78ec\x20by\x70as\x73" ascii wide nocase
        $cloak6 = "\x20-N\x6FP " ascii wide nocase
        $cloak7 = "\x20-e\x6Eco\x64ed" ascii wide nocase
        $cloak8 = "\x20-e\x6Ec " ascii wide nocase
        $cloak9 = "\x24Er\x72or\x41ct\x69on\x50re\x66er\x65nc\x65" ascii wide nocase
        $zip0 = "\x44ef\x6Cat\x65St\x72ea\x6D" ascii wide nocase
        $zip1 = "\x47Zi\x70St\x72ea\x6D" ascii wide nocase
        $zip2 = "\x49O.\x43om\x70re\x73si\x6Fn" ascii wide nocase
        $zip3 = "\x2ETo\x43ha\x72Ar\x72ay\x28" ascii wide nocase
        $zip4 = "\x2Dbx\x6Fr" ascii wide nocase
        $zip5 = "\x2ERe\x61dT\x6FEn\x64()" ascii wide nocase
        $zip6 = "\x5Bch\x61r[\x5D]" ascii wide nocase
        $zip7 = "\x2Dsp\x6Cit\x20" ascii wide nocase
        $ctx0 = "\x5BSy\x73te\x6D.T\x65xt\x2EEn\x63od\x69ng\x5D::" ascii wide nocase
        $ctx1 = "\x5BTe\x78t.\x45nc\x6Fdi\x6Eg]\x3A:" ascii wide nocase
        $ctx2 = "\x5BSy\x73te\x6D.C\x6Fnv\x65rt\x5D::" ascii wide nocase
        $ctx3 = "\x5BCo\x6Eve\x72t]\x3A:" ascii wide nocase
        $ctx4 = "\x24Ex\x65cu\x74io\x6ECo\x6Ete\x78t." ascii wide nocase
        $ctx5 = "\x5BSy\x73te\x6D.I\x4F.M\x65mo\x72yS\x74re\x61m]" ascii wide nocase
        $ctx6 = "\x5BBy\x74e[\x5D]$" ascii wide nocase
        $ctx7 = "\x5BBy\x74e[\x5D] \x24" ascii wide nocase
        $ctx8 = "\x24en\x76:C\x6FmS\x70ec" ascii wide nocase
        $ctx9 = "\x24en\x76:P\x53Mo\x64ul\x65Pa\x74h" ascii wide nocase
    condition:
        Script_Text_Reasonable and
        any of ($ctx*) and (#cast0 + #cast1 + #cast2 + #cast3 + #cast4 >= 3) and any of ($run*) and 2 of ($cast*) and any of ($host*) and
        ((any of ($hide*) and any of ($cloak*) and any of ($ob*)) or (2 of ($ob*) and 2 of ($host*) and any of ($zip*))) and
        (
            for any of ($run*) : (
                for any i in (1..#) : (any of ($cast*) in (@[i] - 12288..@[i] + 12288))
            ) or
            ($cast0 and 4 of ($cast*) and
             for any i in (1..#cast0) : (
                 any of ($host*) in (@cast0[i] - 2048..@cast0[i] + 2048) and
                 2 of ($cast1,$cast2,$cast3,$cast4) in (@cast0[i] - 1024..@cast0[i] + 1024)
             ))
        )
}

rule Trojan_BAT_ExpandedCommandRunner
{
    meta:
        description = "Batch string reconstruction combined with a hidden PowerShell stage and dynamic dispatch"
        author = "PYAS Security"
        date = "2026-12-30"
    strings:
        $header0 = "\x40ec\x68o \x6Fff" ascii wide nocase
        $header1 = "\x40ec\x68o \x6Fff\x20&" ascii wide nocase
        $header2 = "\x40ec\x68o \x6Fff\x26" ascii wide nocase
        $header3 = "\x73et\x6Coc\x61l" ascii wide nocase
        $header4 = "\x63md\x2Eex\x65 /\x63" ascii wide nocase
        $header5 = "\x25CO\x4DSP\x45C%" ascii wide nocase
        $set0 = "\x73et\x20" ascii wide nocase
        $set1 = "\x73et\x20\x22" ascii wide nocase
        $set2 = "\x73et\x20/a\x20" ascii wide nocase
        $set3 = "\x73et\x20/p\x20" ascii wide nocase
        $set4 = "\x67ot\x6F " ascii wide nocase
        $set5 = "\x63hc\x70 " ascii wide nocase
        $set6 = "\x45na\x62le\x44el\x61ye\x64Ex\x70an\x73io\x6E" ascii wide nocase
        $set7 = "\x44is\x61bl\x65De\x6Cay\x65dE\x78pa\x6Esi\x6Fn" ascii wide nocase
        $stage0 = "\x70ow\x65rs\x68el\x6C" ascii wide nocase
        $stage1 = "\x70ws\x68.e\x78e" ascii wide nocase
        $hide0 = "\x76bh\x69de" ascii wide nocase
        $hide1 = "\x2C0,\x66al\x73e" ascii wide nocase
        $hide2 = "\x2C 0\x2C F\x61ls\x65" ascii wide nocase
        $hide3 = "\x2C0,\x74ru\x65" ascii wide nocase
        $hide4 = "\x2C 0\x2C T\x72ue" ascii wide nocase
        $hide5 = "\x2C0)" ascii wide nocase
        $hide6 = "\x2C 0\x29" ascii wide nocase
        $hide7 = "\x2Dw \x68id\x64en" ascii wide nocase
        $hide8 = "\x20-w\x20h " ascii wide nocase
        $hide9 = "\x20-w\x69n \x68id\x64en" ascii wide nocase
        $hide10 = "\x20-w\x69nd\x6Fws\x74yl\x65 h\x69dd\x65n" ascii wide nocase
        $hide11 = "\x20-w\x69nd\x6Fw \x68id\x64en" ascii wide nocase
        $hide12 = "\x20-w\x69nd\x6Fws\x74yl\x65 h\x20" ascii wide nocase
        $hide13 = "\x20-w\x69nd\x6Fws\x74yl\x65 1" ascii wide nocase
        $hide14 = "\x20-w\x201 " ascii wide nocase
        $hide15 = "\x20-w\x69 h\x69dd\x65n" ascii wide nocase
        $hide16 = "\x20-w\x20hi\x64" ascii wide nocase
        $run0 = "\x46ro\x6DBa\x73e6\x34St\x72in\x67" ascii wide nocase
        $run1 = "\x47et\x53tr\x69ng\x28" ascii wide nocase
        $run2 = "\x69nv\x6Fke\x2Dex\x70re\x73si\x6Fn" ascii wide nocase
        $run3 = "\x69ex\x20" ascii wide nocase
        $run4 = "\x69ex\x28" ascii wide nocase
        $run5 = "\x2Edo\x77nl\x6Fad\x73tr\x69ng" ascii wide nocase
        $run6 = "\x2Edo\x77nl\x6Fad\x64at\x61" ascii wide nocase
        $run7 = "\x2Edo\x77nl\x6Fad\x66il\x65" ascii wide nocase
        $run8 = "\x57eb\x43li\x65nt" ascii wide nocase
        $run9 = "\x5Bsc\x72ip\x74bl\x6Fck\x5D::\x43re\x61te" ascii wide nocase
        $run10 = "\x2EIn\x76ok\x65(" ascii wide nocase
        $run11 = "\x3A:L\x6Fad\x28" ascii wide nocase
        $run12 = "\x2Den\x63od\x65dc\x6Fmm\x61nd" ascii wide nocase
        $run13 = "\x20-e\x6Ec " ascii wide nocase
        $run14 = "\x20-e\x20" ascii wide nocase
        $run15 = "\x20-e\x63 " ascii wide nocase
        $env0 = "\x25ra\x6Edo\x6D%" ascii wide nocase
        $env1 = "\x25te\x6Dp%" ascii wide nocase
        $env2 = "\x25ap\x70da\x74a%" ascii wide nocase
        $env3 = "\x25~d\x700" ascii wide nocase
        $env4 = "\x25~f\x30" ascii wide nocase
        $env6 = "\x25wi\x6Edi\x72%" ascii wide nocase
        $env7 = "\x25sy\x73te\x6Dro\x6Ft%" ascii wide nocase
        $opts0 = "\x20-n\x6Fp" ascii wide nocase
        $opts1 = "\x20-e\x78ec\x20by\x70as\x73" ascii wide nocase
        $opts2 = "\x20-e\x70 b\x79pa\x73s" ascii wide nocase
        $opts3 = "\x20-e\x78ec\x75ti\x6Fnp\x6Fli\x63y \x62yp\x61ss" ascii wide nocase
        $opts4 = "\x20-n\x6Fni" ascii wide nocase
        $opts5 = "\x20-n\x6Fex\x69t" ascii wide nocase
        $opts6 = "\x20-c\x20" ascii wide nocase
        $opts7 = "\x20-c\x6Fmm\x61nd\x20" ascii wide nocase
        $pieces0 = "\x3A~0" ascii wide nocase
        $pieces1 = "\x3A~1" ascii wide nocase
        $pieces2 = "\x3A~2" ascii wide nocase
        $pieces3 = "\x3A~3" ascii wide nocase
        $pieces4 = "\x3A~4" ascii wide nocase
        $pieces5 = "\x3A~5" ascii wide nocase
        $pieces6 = "\x3A~6" ascii wide nocase
        $pieces7 = "\x3A~7" ascii wide nocase
        $pieces8 = "\x3A~8" ascii wide nocase
        $pieces9 = "\x3A~9" ascii wide nocase
    condition:
        Script_Text_Reasonable and
        any of ($header*) and any of ($set*) and any of ($stage*) and any of ($hide*) and any of ($run*) and 2 of ($header*) and
        ((#set0 >= 18 and (2 of ($env*) or any of ($opts*) or 2 of ($run*))) or (3 of ($pieces*) and any of ($opts*)) or
         (2 of ($env*) and 2 of ($opts*) and 2 of ($run*)))
}

rule Trojan_LNK_ConcealedEmbeddedInterpreter
{
    meta:
        description = "Shortcut header with command shell, obscured interpreter and decoding, transient or embedded-file staging"
        author = "PYAS Security"
        date = "2026-12-30"
    strings:
        $ps0 = "\x70ow\x65rs\x68el\x6C" ascii wide nocase
        $ps1 = "\x70ws\x68.e\x78e" ascii wide nocase
        $shell0 = "\x63md\x2Eex\x65" ascii wide nocase
        $shell1 = "\x25co\x6Dsp\x65c%" ascii wide nocase
        $shell2 = "\x63md\x20/c" ascii wide nocase
        $hide0 = "\x76bh\x69de" ascii wide nocase
        $hide1 = "\x2C0,\x66al\x73e" ascii wide nocase
        $hide2 = "\x2C 0\x2C F\x61ls\x65" ascii wide nocase
        $hide3 = "\x2C0,\x74ru\x65" ascii wide nocase
        $hide4 = "\x2C 0\x2C T\x72ue" ascii wide nocase
        $hide5 = "\x2C0)" ascii wide nocase
        $hide6 = "\x2C 0\x29" ascii wide nocase
        $hide7 = "\x2Dw \x68id\x64en" ascii wide nocase
        $hide8 = "\x20-w\x20h " ascii wide nocase
        $hide9 = "\x20-w\x69n \x68id\x64en" ascii wide nocase
        $hide10 = "\x20-w\x69nd\x6Fws\x74yl\x65 h\x69dd\x65n" ascii wide nocase
        $hide11 = "\x20-w\x69nd\x6Fw \x68id\x64en" ascii wide nocase
        $hide12 = "\x20-w\x69nd\x6Fws\x74yl\x65 h\x20" ascii wide nocase
        $hide13 = "\x20-w\x69nd\x6Fws\x74yl\x65 1" ascii wide nocase
        $hide14 = "\x20-w\x201 " ascii wide nocase
        $hide15 = "\x20-w\x69 h\x69dd\x65n" ascii wide nocase
        $hide16 = "\x20-w\x20hi\x64" ascii wide nocase
        $run0 = "\x46ro\x6DBa\x73e6\x34St\x72in\x67" ascii wide nocase
        $run1 = "\x47et\x53tr\x69ng\x28" ascii wide nocase
        $run2 = "\x69nv\x6Fke\x2Dex\x70re\x73si\x6Fn" ascii wide nocase
        $run3 = "\x69ex\x20" ascii wide nocase
        $run4 = "\x69ex\x28" ascii wide nocase
        $run5 = "\x2Edo\x77nl\x6Fad\x73tr\x69ng" ascii wide nocase
        $run6 = "\x2Edo\x77nl\x6Fad\x64at\x61" ascii wide nocase
        $run7 = "\x2Edo\x77nl\x6Fad\x66il\x65" ascii wide nocase
        $run8 = "\x57eb\x43li\x65nt" ascii wide nocase
        $run9 = "\x5Bsc\x72ip\x74bl\x6Fck\x5D::\x43re\x61te" ascii wide nocase
        $run10 = "\x2EIn\x76ok\x65(" ascii wide nocase
        $run11 = "\x3A:L\x6Fad\x28" ascii wide nocase
        $run12 = "\x2Den\x63od\x65dc\x6Fmm\x61nd" ascii wide nocase
        $run13 = "\x20-e\x6Ec " ascii wide nocase
        $run14 = "\x20-e\x20" ascii wide nocase
        $run15 = "\x20-e\x63 " ascii wide nocase
        $opts0 = "\x20-n\x6Fp" ascii wide nocase
        $opts1 = "\x20-e\x78ec\x20by\x70as\x73" ascii wide nocase
        $opts2 = "\x20-e\x70 b\x79pa\x73s" ascii wide nocase
        $opts3 = "\x20-e\x78ec\x75ti\x6Fnp\x6Fli\x63y \x62yp\x61ss" ascii wide nocase
        $opts4 = "\x20-n\x6Fni" ascii wide nocase
        $opts5 = "\x20-n\x6Fex\x69t" ascii wide nocase
        $opts6 = "\x20-c\x20" ascii wide nocase
        $opts7 = "\x20-c\x6Fmm\x61nd\x20" ascii wide nocase
        $env0 = "\x47et\x53pe\x63ia\x6CFo\x6Cde\x72(2" ascii wide nocase
        $env1 = "\x25TE\x4DP%" ascii wide nocase
        $env2 = "\x25AP\x50DA\x54A%" ascii wide nocase
        $env3 = "\x25TM\x50%" ascii wide nocase
        $env4 = "\x25LO\x43AL\x41PP\x44AT\x41%" ascii wide nocase
        $env5 = "\x45xp\x61nd\x45nv\x69ro\x6Eme\x6EtS\x74ri\x6Egs" ascii wide nocase
        $env6 = "\x47et\x54em\x70Na\x6De" ascii wide nocase
        $env7 = "\x2ESp\x65ci\x61lF\x6Fld\x65rs" ascii wide nocase
        $env8 = "\x41pp\x44at\x61" ascii wide nocase
        $env9 = "\x5CTe\x6Dp\x5C" ascii wide nocase
        $drop0 = "\x66in\x64st\x72 " ascii wide nocase
        $drop1 = "\x2Eln\x6B" ascii wide nocase
        $drop2 = "\x6Dor\x65 +" ascii wide nocase
        $drop3 = "\x52ea\x64Al\x6CBy\x74es" ascii wide nocase
        $drop4 = "\x2ESu\x62st\x72in\x67(" ascii wide nocase
        $drop5 = "\x53el\x65ct\x2DSt\x72in\x67" ascii wide nocase
        $drop6 = "\x47et\x2DCo\x6Ete\x6Et" ascii wide nocase
        $drop7 = "\x47C " ascii wide nocase
        $drop8 = "\x2ERe\x61dA\x6ClT\x65xt" ascii wide nocase
        $drop9 = "\x2EIn\x64ex\x4Ff(" ascii wide nocase
        $drop10 = "\x53ta\x72t-\x50ro\x63es\x73" ascii wide nocase
        $drop11 = "\x43op\x79-I\x74em" ascii wide nocase
        $drop12 = "\x2ERe\x61dT\x6FEn\x64" ascii wide nocase
    condition:
        Script_Text_Reasonable and
        uint32(0) == 0x4c and uint32(4) == 0x00021401 and any of ($ps*) and any of ($hide*) and
        ((any of ($shell*) and any of ($run*) and any of ($opts*)) or (2 of ($drop*) and any of ($env*) and (any of ($opts*) or any of ($run*))))
}

rule TrojanDownloader_Linux_UnlinkedNetworkLaunch
{
    meta:
        description = "Temporary command chain uses alternate transport, executable permissions and removal of retrieved artifacts"
        author = "PYAS Security"
        date = "2026-12-30"
    strings:
        $net0 = "\x77ge\x74 " ascii wide nocase
        $net1 = "\x63ur\x6C " ascii wide nocase
        $net2 = "\x62us\x79bo\x78 w\x67et" ascii wide nocase
        $net3 = "\x74ft\x70 " ascii wide nocase
        $link0 = "\x68tt\x70:/\x2F" ascii wide nocase
        $link1 = "\x68tt\x70s:\x2F/" ascii wide nocase
        $perm0 = "\x63hm\x6Fd \x3777" ascii wide nocase
        $perm1 = "\x63hm\x6Fd \x2Bx" ascii wide nocase
        $perm2 = "\x63hm\x6Fd \x3755" ascii wide nocase
        $perm3 = "\x63hm\x6Fd \x3077\x37" ascii wide nocase
        $perm4 = "\x63hm\x6Fd \x2Brw\x78" ascii wide nocase
        $del0 = "\x72m \x2Drf\x20" ascii wide nocase
        $del1 = "\x72m \x2Df " ascii wide nocase
        $del2 = "\x3Brm\x20" ascii wide nocase
        $del3 = "\x3B r\x6D " ascii wide nocase
        $del4 = "\x75nl\x69nk\x20" ascii wide nocase
        $launch0 = "\x3B./" ascii wide nocase
        $launch1 = "\x3B .\x2F" ascii wide nocase
        $launch2 = "\x26& \x2E/" ascii wide nocase
        $launch3 = "\x26&.\x2F" ascii wide nocase
        $launch4 = "\x3Bsh\x20" ascii wide nocase
        $launch5 = "\x3B s\x68 " ascii wide nocase
        $launch6 = "\x3Bba\x73h " ascii wide nocase
        $launch7 = "\x3B b\x61sh\x20" ascii wide nocase
        $launch8 = "\x3B /\x62in\x2Fsh\x20" ascii wide nocase
        $launch9 = "\x3Bsh\x20/" ascii wide nocase
        $launch10 = "\x2Ftm\x70/" ascii wide nocase
        $launch11 = "\x2Fde\x76/s\x68m/" ascii wide nocase
        $stage0 = "\x63d \x2Ftm\x70" ascii wide nocase
        $stage1 = "\x63d \x2Fva\x72/r\x75n" ascii wide nocase
        $stage2 = "\x63d \x2Fde\x76/s\x68m" ascii wide nocase
        $stage3 = "\x63d \x2Fva\x72/t\x6Dp" ascii wide nocase
        $stage4 = "\x2Ftm\x70/" ascii wide nocase
        $stage5 = "\x2Fva\x72/r\x75n/" ascii wide nocase
        $stage6 = "\x2Fde\x76/s\x68m" ascii wide nocase
        $stage7 = "\x62us\x79bo\x78" ascii wide nocase
        $stage8 = "\x2Fva\x72/l\x69b/" ascii wide nocase
        $stage9 = "\x2Fde\x76/n\x75ll" ascii wide nocase
        $stage10 = "\x6Bil\x6Cal\x6C " ascii wide nocase
        $stage11 = "\x70ki\x6Cl " ascii wide nocase
        $stage12 = "\x2Fpr\x6Fc/" ascii wide nocase
        $stage13 = "\x72m \x2Drf\x20*" ascii wide nocase
        $stage14 = "\x2Fbi\x6E/b\x75sy\x62ox" ascii wide nocase
        $stage15 = "\x74ft\x70 " ascii wide nocase
    condition:
        Script_Text_Reasonable and
        any of ($net*) and any of ($link*) and any of ($perm*) and any of ($del*) and any of ($launch*) and
        ((($perm0 or $perm3) and 2 of ($stage*) and (2 of ($net*) or #net0 >= 2 or #del0 >= 2)) or
         (2 of ($net*) and 2 of ($stage*) and (#perm1 >= 2 or #net0 >= 2) and any of ($launch0,$launch1,$launch2,$launch3)))
}

rule Trojan_JS_HostByteArrayUnpack
{
    meta:
        description = "Repeated character reconstruction with dynamic execution and native automation dispatch"
        author = "PYAS Security"
        date = "2026-12-30"
    strings:
        $host0 = "\x57Sc\x72ip\x74.S\x68el\x6C" ascii wide nocase
        $host1 = "\x53he\x6Cl.\x41pp\x6Cic\x61ti\x6Fn" ascii wide nocase
        $host2 = "\x53cr\x69pt\x69ng\x2EFi\x6CeS\x79st\x65mO\x62je\x63t" ascii wide nocase
        $host3 = "\x41DO\x44B.\x53tr\x65am" ascii wide nocase
        $host4 = "\x4DSX\x4DL2\x2EXM\x4CHT\x54P" ascii wide nocase
        $host5 = "\x57in\x48tt\x70.W\x69nH\x74tp\x52eq\x75es\x74" ascii wide nocase
        $host6 = "\x45xp\x61nd\x45nv\x69ro\x6Eme\x6EtS\x74ri\x6Egs" ascii wide nocase
        $host7 = "\x4Dic\x72os\x6Fft\x2EXM\x4CHT\x54P" ascii wide nocase
        $com0 = "\x41ct\x69ve\x58Ob\x6Aec\x74" ascii wide nocase
        $com1 = "\x43re\x61te\x4Fbj\x65ct\x28" ascii wide nocase
        $com2 = "\x47et\x4Fbj\x65ct\x28" ascii wide nocase
        $ws0 = "\x57Sc\x72ip\x74.S\x6Cee\x70" ascii wide nocase
        $ws1 = "\x57Sc\x72ip\x74.Q\x75it" ascii wide nocase
        $ws2 = "\x57Sc\x72ip\x74.A\x72gu\x6Den\x74s" ascii wide nocase
        $ws3 = "\x57Sc\x72ip\x74.S\x63ri\x70tF\x75ll\x4Eam\x65" ascii wide nocase
        $ws4 = "\x57Sc\x72ip\x74.S\x63ri\x70tN\x61me" ascii wide nocase
        $ws5 = "\x57Sc\x72ip\x74.C\x72ea\x74eO\x62je\x63t" ascii wide nocase
        $ws6 = "\x57Sc\x72ip\x74[" ascii wide nocase
        $ws7 = "\x57Sc\x72ip\x74.E\x63ho" ascii wide nocase
        $code0 = "\x66ro\x6DCh\x61rC\x6Fde" ascii wide nocase
        $code1 = "\x63ha\x72Co\x64eA\x74" ascii wide nocase
        $ev0 = "\x65va\x6C(" ascii wide nocase
        $ev1 = "\x65va\x6C (" ascii wide nocase
        $ev2 = "\x6Eew\x20Fu\x6Ect\x69on\x28" ascii wide nocase
        $ev3 = "\x6Eew\x20Fu\x6Ect\x69on\x20(" ascii wide nocase
        $work0 = "\x2Ere\x70la\x63e(" ascii wide nocase
        $work1 = "\x2Esp\x6Cit\x28" ascii wide nocase
        $work2 = "\x2Ejo\x69n(" ascii wide nocase
        $work3 = "\x2Ere\x76er\x73e(" ascii wide nocase
        $work4 = "\x2Esu\x62st\x72(" ascii wide nocase
        $work5 = "\x2Esl\x69ce\x28" ascii wide nocase
        $work6 = "\x70ar\x73eI\x6Et(" ascii wide nocase
        $work7 = "\x75ne\x73ca\x70e(" ascii wide nocase
        $work8 = "\x2Ein\x64ex\x4Ff(" ascii wide nocase
        $work9 = "\x2Esu\x62st\x72in\x67(" ascii wide nocase
        $win0 = "\x2ERu\x6E(" ascii wide nocase
        $win1 = "\x2EEx\x65c(" ascii wide nocase
        $win2 = "\x2ERu\x6E " ascii wide nocase
        $win3 = "\x53he\x6ClE\x78ec\x75te" ascii wide nocase
        $win4 = "\x2Eru\x6E (" ascii wide nocase
        $win5 = "\x2ESh\x65ll\x45xe\x63ut\x65(" ascii wide nocase
        $target0 = "\x47et\x53pe\x63ia\x6CFo\x6Cde\x72(2" ascii wide nocase
        $target1 = "\x25TE\x4DP%" ascii wide nocase
        $target2 = "\x25AP\x50DA\x54A%" ascii wide nocase
        $target3 = "\x47et\x54em\x70Na\x6De" ascii wide nocase
        $target4 = "\x25TM\x50%" ascii wide nocase
        $target5 = "\x2ESa\x76eT\x6FFi\x6Ce" ascii wide nocase
        $target6 = "\x2Ere\x73po\x6Ese\x42od\x79" ascii wide nocase
        $target7 = "\x2ESa\x76eT\x6FFi\x6Ce(" ascii wide nocase
        $target8 = "\x41pp\x44at\x61" ascii wide nocase
        $target9 = "\x2ECr\x65at\x65Te\x78tF\x69le" ascii wide nocase
        $target10 = "\x2EGe\x74Fi\x6Ce(" ascii wide nocase
        $stage0 = "\x70ow\x65rs\x68el\x6C" ascii wide nocase
        $stage1 = "\x63md\x2Eex\x65" ascii wide nocase
        $stage2 = "\x25co\x6Dsp\x65c%" ascii wide nocase
        $stage3 = "\x2ESh\x65ll\x45xe\x63ut\x65(" ascii wide nocase
        $stage4 = "\x63sc\x72ip\x74.e\x78e" ascii wide nocase
        $stage5 = "\x77sc\x72ip\x74.e\x78e" ascii wide nocase
        $stage6 = "\x6Dsh\x74a" ascii wide nocase
        $stage7 = "\x72eg\x73vr\x332" ascii wide nocase
        $stage8 = "\x72un\x64ll\x332" ascii wide nocase
        $stage9 = "\x20-n\x6Fp " ascii wide nocase
        $stage10 = "\x20-w\x20hi\x64de\x6E" ascii wide nocase
        $stage11 = "\x2Eex\x65 " ascii wide nocase
        $stage12 = "\x2Esc\x72" ascii wide nocase
        $stage13 = "\x2Edl\x6C" ascii wide nocase
        $stage14 = "\x2Eba\x74" ascii wide nocase
        $stage15 = "\x2Evb\x73" ascii wide nocase
        $stage16 = "\x2Eps\x31" ascii wide nocase
    condition:
        Script_Text_Reasonable and
        any of ($com*) and any of ($code*) and any of ($ev*) and
        (((2 of ($ws*) or ($host0 and any of ($win*))) and (2 of ($work*) or #code0>=6 or #code1>=4)) or
         (any of ($ws*) and 3 of ($work*) and (any of ($stage*) or any of ($target*) or 2 of ($host*))))
}

rule Trojan_PS_EncodedByteRelay
{
    meta:
        description = "PowerShell scriptblock invocation of byte-decoded text coupled to encoded retrieval or an explicit concealed window"
        author = "PYAS Security"
        date = "2026-12-30"
    strings:
        $ps0 = "\x5BTe\x78t.\x45nc\x6Fdi\x6Eg]\x3A:" ascii wide nocase
        $ps1 = "\x5BSy\x73te\x6D.T\x65xt\x2EEn\x63od\x69ng\x5D::" ascii wide nocase
        $ps2 = "\x4Eew\x2DOb\x6Aec\x74 S\x79st\x65m.\x4Eet\x2EWe\x62Cl\x69en\x74" ascii wide nocase
        $ps3 = "\x5BSy\x73te\x6D.C\x6Fnv\x65rt\x5D::" ascii wide nocase
        $ps4 = "\x5BCo\x6Eve\x72t]\x3A:" ascii wide nocase
        $bytes0 = "\x46ro\x6DBa\x73e6\x34St\x72in\x67(" ascii wide nocase
        $bytes1 = "\x2EGe\x74St\x72in\x67(" ascii wide nocase
        $bytes2 = "\x5D::\x47et\x53tr\x69ng\x28" ascii wide nocase
        $bytes3 = "\x2EDo\x77nl\x6Fad\x44at\x61(" ascii wide nocase
        $bytes4 = "\x2EDo\x77nl\x6Fad\x53tr\x69ng\x28" ascii wide nocase
        $eval0 = "\x49EX\x20(" ascii wide nocase
        $eval1 = "\x49EX\x28" ascii wide nocase
        $eval2 = "\x49EX\x20$" ascii wide nocase
        $eval3 = "\x49nv\x6Fke\x2DEx\x70re\x73si\x6Fn \x24" ascii wide nocase
        $eval4 = "\x49nv\x6Fke\x2DEx\x70re\x73si\x6Fn \x28" ascii wide nocase
        $eval5 = "\x5BSc\x72ip\x74Bl\x6Fck\x5D::\x43re\x61te\x28" ascii wide nocase
        $eval6 = "\x2EIn\x76ok\x65()" ascii wide nocase
        $hide0 = "\x20-n\x6Fp " ascii wide nocase
        $hide1 = "\x20-n\x6Fni\x6Ete\x72ac\x74iv\x65" ascii wide nocase
        $hide2 = "\x20-w\x20hi\x64de\x6E" ascii wide nocase
        $hide3 = "\x20-W\x69nd\x6FwS\x74yl\x65 H\x69dd\x65n" ascii wide nocase
        $hide4 = "\x20-w\x20h " ascii wide nocase
        $hide5 = "\x20-w\x69n \x68id\x64en" ascii wide nocase
        $hide6 = "\x20-E\x78ec\x75ti\x6FnP\x6Fli\x63y \x42yp\x61ss" ascii wide nocase
        $hide7 = "\x20-e\x70 b\x79pa\x73s" ascii wide nocase
        $hide8 = "\x20-e\x78ec\x20by\x70as\x73" ascii wide nocase
        $hide9 = "\x20-w\x69nd\x6Fw \x68id\x64en" ascii wide nocase
        $act0 = "\x20-j\x6Fin\x20" ascii wide nocase
        $act1 = "\x5Bch\x61r]" ascii wide nocase
        $act2 = "\x2Dbx\x6Fr" ascii wide nocase
        $act3 = "\x2ERe\x70la\x63e(" ascii wide nocase
        $act4 = "\x20-r\x65pl\x61ce\x20" ascii wide nocase
        $act5 = "\x2ESp\x6Cit\x28" ascii wide nocase
        $act6 = "\x5BBy\x74e[\x5D]" ascii wide nocase
        $act7 = "\x47Zi\x70St\x72ea\x6D" ascii wide nocase
        $act8 = "\x4Dem\x6Fry\x53tr\x65am" ascii wide nocase
        $act9 = "\x2EGe\x74By\x74es\x28" ascii wide nocase
        $act10 = "\x2EGe\x74St\x72ea\x6D(" ascii wide nocase
        $act11 = "\x44ow\x6Elo\x61dS\x74ri\x6Eg" ascii wide nocase
        $act12 = "\x2ETo\x43ha\x72Ar\x72ay\x28" ascii wide nocase
        $act13 = "\x5BSy\x73te\x6D.N\x65t.\x57eb\x43li\x65nt\x5D" ascii wide nocase
        $act14 = "\x24en\x76:T\x45MP" ascii wide nocase
        $act15 = "\x2EFr\x6FmB\x61se\x364S\x74ri\x6Eg(" ascii wide nocase
        $act16 = "\x57eb\x43li\x65nt" ascii wide nocase
        $ps10 = "\x70ow\x65rs\x68el\x6C" ascii wide nocase
        $ps11 = "\x70ws\x68.e\x78e" ascii wide nocase
        $ps12 = "\x24en\x76:" ascii wide nocase
        $ps13 = "\x4Eew\x2DOb\x6Aec\x74 " ascii wide nocase
        $ps14 = "\x24Er\x72or\x41ct\x69on\x50re\x66er\x65nc\x65" ascii wide nocase
        $ps15 = "\x53cr\x69pt\x42lo\x63k" ascii wide nocase
        $ps16 = "\x5BNe\x74.W\x65bC\x6Cie\x6Et]" ascii wide nocase
        $psctx0 = "\x5BSy\x73te\x6D.C\x6Fnv\x65rt\x5D::" ascii wide nocase
        $psctx1 = "\x5BSy\x73te\x6D.I\x4F.C\x6Fmp\x72es\x73io\x6E" ascii wide nocase
        $psctx2 = "\x5BCo\x6Eve\x72t]\x3A:" ascii wide nocase
        $psctx3 = "\x5BIO\x2ECo\x6Dpr\x65ss\x69on" ascii wide nocase
        $psctx4 = "\x5BSy\x73te\x6D.T\x65xt\x2EEn\x63od\x69ng\x5D::" ascii wide nocase
        $psctx5 = "\x5BSy\x73te\x6D.N\x65t.\x57eb\x43li\x65nt\x5D" ascii wide nocase
        $psctx6 = "\x5BTe\x78t.\x45nc\x6Fdi\x6Eg]\x3A:" ascii wide nocase
        $psctx7 = "\x5BSy\x73te\x6D.R\x65fl\x65ct\x69on\x2EAs\x73em\x62ly\x5D::" ascii wide nocase
        $psctx8 = "\x5BRe\x66le\x63ti\x6Fn.\x41ss\x65mb\x6Cy]\x3A:" ascii wide nocase
        $psctx9 = "\x5BSc\x72ip\x74Bl\x6Fck\x5D::\x43re\x61te" ascii wide nocase
    condition:
        Script_Text_Reasonable and
        2 of ($psctx*) and any of ($ps*) and any of ($eval*) and any of ($ps1*) and (2 of ($bytes*) or ($bytes0 and 2 of ($ps*))) and
        (2 of ($hide*) or (2 of ($act*) and (any of ($hide*) or $bytes3 or $bytes4 or 2 of ($eval*))))
}

rule Trojan_HTA_MinimizedCommandDispatch
{
    meta:
        description = "Small HTML application combines script-host automation with window suppression and downloaded or obfuscated interpreter command"
        author = "PYAS Security"
        date = "2026-12-30"
    strings:
        $html0 = "\x3Csc\x72ip\x74" ascii wide nocase
        $win0 = "\x77in\x64ow\x2Ecl\x6Fse\x28" ascii wide nocase
        $win1 = "\x73el\x66.c\x6Cos\x65(" ascii wide nocase
        $win2 = "\x77in\x64ow\x2Ere\x73iz\x65To\x28" ascii wide nocase
        $win3 = "\x77in\x64ow\x2Emo\x76eT\x6F(" ascii wide nocase
        $win4 = "\x77in\x64ow\x73ta\x74e=" ascii wide nocase
        $win5 = "\x73ho\x77in\x74as\x6Bba\x72=" ascii wide nocase
        $win6 = "\x3Cht\x61:a\x70pl\x69ca\x74io\x6E" ascii wide nocase
        $obj0 = "\x41ct\x69ve\x58Ob\x6Aec\x74" ascii wide nocase
        $obj1 = "\x43re\x61te\x4Fbj\x65ct\x28" ascii wide nocase
        $obj2 = "\x47et\x4Fbj\x65ct\x28" ascii wide nocase
        $run0 = "\x2ERu\x6E(" ascii wide nocase
        $run1 = "\x2EEx\x65c(" ascii wide nocase
        $run2 = "\x2ERu\x6E " ascii wide nocase
        $run3 = "\x53he\x6ClE\x78ec\x75te" ascii wide nocase
        $run4 = "\x2Eru\x6E (" ascii wide nocase
        $run5 = "\x2ESh\x65ll\x45xe\x63ut\x65(" ascii wide nocase
        $stage0 = "\x70ow\x65rs\x68el\x6C" ascii wide nocase
        $stage1 = "\x63md\x2Eex\x65" ascii wide nocase
        $stage2 = "\x25co\x6Dsp\x65c%" ascii wide nocase
        $stage3 = "\x2ESh\x65ll\x45xe\x63ut\x65(" ascii wide nocase
        $stage4 = "\x63sc\x72ip\x74.e\x78e" ascii wide nocase
        $stage5 = "\x77sc\x72ip\x74.e\x78e" ascii wide nocase
        $stage6 = "\x6Dsh\x74a" ascii wide nocase
        $stage7 = "\x72eg\x73vr\x332" ascii wide nocase
        $stage8 = "\x72un\x64ll\x332" ascii wide nocase
        $stage9 = "\x20-n\x6Fp " ascii wide nocase
        $stage10 = "\x20-w\x20hi\x64de\x6E" ascii wide nocase
        $stage11 = "\x2Eex\x65 " ascii wide nocase
        $stage12 = "\x2Esc\x72" ascii wide nocase
        $stage13 = "\x2Edl\x6C" ascii wide nocase
        $stage14 = "\x2Eba\x74" ascii wide nocase
        $stage15 = "\x2Evb\x73" ascii wide nocase
        $stage16 = "\x2Eps\x31" ascii wide nocase
        $ash0 = "\x57Sc\x72ip\x74.S\x68el\x6C" ascii wide nocase
        $ash1 = "\x53he\x6Cl.\x41pp\x6Cic\x61ti\x6Fn" ascii wide nocase
        $ash2 = "\x53cr\x69pt\x69ng\x2EFi\x6CeS\x79st\x65mO\x62je\x63t" ascii wide nocase
        $ash3 = "\x41DO\x44B.\x53tr\x65am" ascii wide nocase
        $ash4 = "\x4DSX\x4DL2\x2EXM\x4CHT\x54P" ascii wide nocase
        $ash5 = "\x57in\x48tt\x70.W\x69nH\x74tp\x52eq\x75es\x74" ascii wide nocase
        $ash6 = "\x45xp\x61nd\x45nv\x69ro\x6Eme\x6EtS\x74ri\x6Egs" ascii wide nocase
        $ash7 = "\x4Dic\x72os\x6Fft\x2EXM\x4CHT\x54P" ascii wide nocase
        $hide0 = "\x20-w\x69nd\x6Fws\x74yl\x65 h\x69dd\x65n" ascii wide nocase
        $hide1 = "\x20-w\x20hi\x64de\x6E" ascii wide nocase
        $hide2 = "\x20-n\x6Fp " ascii wide nocase
        $hide3 = "\x20-w\x69n \x68id\x64en" ascii wide nocase
        $hide4 = "\x20-w\x20h " ascii wide nocase
        $hide5 = "\x20-w\x69nd\x6Fw \x68id\x64en" ascii wide nocase
        $hide6 = "\x20-w\x69n \x68 " ascii wide nocase
        $hide7 = "\x20-e\x78ec\x75ti\x6Fnp\x6Fli\x63y \x62yp\x61ss" ascii wide nocase
        $hide8 = "\x20-e\x70 b\x79pa\x73s" ascii wide nocase
        $hide9 = "\x20-n\x6Fni\x6Ete\x72ac\x74iv\x65" ascii wide nocase
        $hide10 = "\x20-n\x6Fni\x20" ascii wide nocase
        $hide11 = "\x20-e\x6Ec " ascii wide nocase
        $hide12 = "\x20-c\x6Fmm\x61nd\x20" ascii wide nocase
        $hide13 = "\x20-e\x78ec\x20by\x70as\x73" ascii wide nocase
        $intent0 = "\x46ro\x6DBa\x73e6\x34St\x72in\x67" ascii wide nocase
        $intent1 = "\x44ow\x6Elo\x61dS\x74ri\x6Eg" ascii wide nocase
        $intent2 = "\x44ow\x6Elo\x61dF\x69le" ascii wide nocase
        $intent3 = "\x2EDo\x77nl\x6Fad\x44at\x61" ascii wide nocase
        $intent4 = "\x49nv\x6Fke\x2DEx\x70re\x73si\x6Fn" ascii wide nocase
        $intent5 = "\x49EX\x20" ascii wide nocase
        $intent6 = "\x20-E\x6Eco\x64ed\x43om\x6Dan\x64" ascii wide nocase
        $intent7 = "\x20-e\x6Ec " ascii wide nocase
        $intent8 = "\x2Ere\x73po\x6Ese\x54ex\x74" ascii wide nocase
        $intent9 = "\x2Ere\x73po\x6Ese\x42od\x79" ascii wide nocase
        $intent10 = "\x2ESa\x76eT\x6FFi\x6Ce" ascii wide nocase
        $intent11 = "\x49nv\x6Fke\x2DWe\x62Re\x71ue\x73t" ascii wide nocase
        $intent12 = "\x57eb\x43li\x65nt" ascii wide nocase
        $intent13 = "\x49nv\x6Fke\x2DRe\x73tM\x65th\x6Fd" ascii wide nocase
        $url0 = "\x68tt\x70:/\x2F" ascii wide nocase
        $url1 = "\x68tt\x70s:\x2F/" ascii wide nocase
    condition:
        Script_Text_Reasonable and
        $html0 and any of ($win*) and any of ($obj*) and any of ($run*) and any of ($stage*) and any of ($ash*) and
        ((2 of ($hide*) and (any of ($intent*) or any of ($url*))) or (any of ($hide*) and any of ($intent*) and any of ($url*)))
}

rule Trojan_JS_AutomationEvalHost
{
    meta:
        description = "Native automation with dynamic evaluation, host control and encoded component reconstruction"
        author = "PYAS Security"
        date = "2026-12-30"
    strings:
        $win0 = "\x57Sc\x72ip\x74.S\x6Cee\x70" ascii wide nocase
        $win1 = "\x57Sc\x72ip\x74.Q\x75it" ascii wide nocase
        $win2 = "\x57Sc\x72ip\x74.S\x63ri\x70tF\x75ll\x4Eam\x65" ascii wide nocase
        $win3 = "\x57Sc\x72ip\x74.A\x72gu\x6Den\x74s" ascii wide nocase
        $win4 = "\x57Sc\x72ip\x74[" ascii wide nocase
        $win5 = "\x57Sc\x72ip\x74.S\x63ri\x70tN\x61me" ascii wide nocase
        $win6 = "\x57Sc\x72ip\x74.C\x72ea\x74eO\x62je\x63t" ascii wide nocase
        $win7 = "\x57Sc\x72ip\x74.N\x65tw\x6Frk" ascii wide nocase
        $com0 = "\x41ct\x69ve\x58Ob\x6Aec\x74" ascii wide nocase
        $com1 = "\x43re\x61te\x4Fbj\x65ct\x28" ascii wide nocase
        $com2 = "\x57Sc\x72ip\x74.C\x72ea\x74eO\x62je\x63t" ascii wide nocase
        $com3 = "\x47et\x4Fbj\x65ct\x28" ascii wide nocase
        $eval0 = "\x65va\x6C(" ascii wide nocase
        $eval1 = "\x65va\x6C (" ascii wide nocase
        $eval2 = "\x6Eew\x20Fu\x6Ect\x69on\x28" ascii wide nocase
        $eval3 = "\x6Eew\x20Fu\x6Ect\x69on\x20(" ascii wide nocase
        $eval4 = "\x46un\x63ti\x6Fn(\x22re\x74ur\x6E" ascii wide nocase
        $eval5 = "\x63on\x73tr\x75ct\x6Fr(\x22re\x74ur\x6E" ascii wide nocase
        $ob0 = "\x66ro\x6DCh\x61rC\x6Fde" ascii wide nocase
        $ob1 = "\x63ha\x72Co\x64eA\x74" ascii wide nocase
        $ob2 = "\x70ar\x73eI\x6Et(" ascii wide nocase
        $ob3 = "\x2Ere\x70la\x63e(" ascii wide nocase
        $ob4 = "\x2Esp\x6Cit\x28" ascii wide nocase
        $ob5 = "\x2Ejo\x69n(" ascii wide nocase
        $ob6 = "\x2Ere\x76er\x73e(" ascii wide nocase
        $ob7 = "\x75ne\x73ca\x70e(" ascii wide nocase
        $ob8 = "\x64ec\x6Fde\x55RI\x43om\x70on\x65nt\x28" ascii wide nocase
        $ob9 = "\x2Esl\x69ce\x28" ascii wide nocase
        $ob10 = "\x2Esu\x62st\x72in\x67(" ascii wide nocase
        $ob11 = "\x2Esu\x62st\x72(" ascii wide nocase
        $ob12 = "\x2Ein\x64ex\x4Ff(" ascii wide nocase
        $host0 = "\x57Sc\x72ip\x74.S\x68el\x6C" ascii wide nocase
        $host1 = "\x53he\x6Cl.\x41pp\x6Cic\x61ti\x6Fn" ascii wide nocase
        $host2 = "\x53cr\x69pt\x69ng\x2EFi\x6CeS\x79st\x65mO\x62je\x63t" ascii wide nocase
        $host3 = "\x41DO\x44B.\x53tr\x65am" ascii wide nocase
        $host4 = "\x4DSX\x4DL2\x2EXM\x4CHT\x54P" ascii wide nocase
        $host5 = "\x57in\x48tt\x70.W\x69nH\x74tp\x52eq\x75es\x74" ascii wide nocase
        $host6 = "\x58ML\x48TT\x50" ascii wide nocase
        $host7 = "\x57Sc\x72ip\x74.N\x65tw\x6Frk" ascii wide nocase
        $host8 = "\x47et\x53pe\x63ia\x6CFo\x6Cde\x72" ascii wide nocase
        $host9 = "\x45xp\x61nd\x45nv\x69ro\x6Eme\x6EtS\x74ri\x6Egs" ascii wide nocase
        $call0 = "\x2ERu\x6E(" ascii wide nocase
        $call1 = "\x2EEx\x65c(" ascii wide nocase
        $call2 = "\x2ESh\x65ll\x45xe\x63ut\x65(" ascii wide nocase
        $call3 = "\x2ERu\x6E " ascii wide nocase
        $call4 = "\x2EEx\x65c " ascii wide nocase
        $call5 = "\x53he\x6ClE\x78ec\x75te\x20" ascii wide nocase
        $file0 = "\x47et\x53pe\x63ia\x6CFo\x6Cde\x72(2" ascii wide nocase
        $file1 = "\x25TE\x4DP%" ascii wide nocase
        $file2 = "\x25AP\x50DA\x54A%" ascii wide nocase
        $file3 = "\x25TM\x50%" ascii wide nocase
        $file4 = "\x2ESa\x76eT\x6FFi\x6Ce" ascii wide nocase
        $file5 = "\x2Ere\x73po\x6Ese\x42od\x79" ascii wide nocase
        $file6 = "\x47et\x54em\x70Na\x6De" ascii wide nocase
        $file7 = "\x2ECr\x65at\x65Te\x78tF\x69le" ascii wide nocase
        $file8 = "\x41DO\x44B.\x53tr\x65am" ascii wide nocase
        $file9 = "\x2ESp\x65ci\x61lF\x6Fld\x65rs" ascii wide nocase
        $file10 = "\x45xp\x61nd\x45nv\x69ro\x6Eme\x6EtS\x74ri\x6Egs" ascii wide nocase
        $file11 = "\x2EOp\x65nT\x65xt\x46il\x65" ascii wide nocase
        $file12 = "\x2EFi\x6CeE\x78is\x74s" ascii wide nocase
        $file13 = "\x25US\x45RP\x52OF\x49LE\x25" ascii wide nocase
        $file14 = "\x2EDe\x6Cet\x65Fi\x6Ce" ascii wide nocase
        $file15 = "\x2EGe\x74Ab\x73ol\x75te\x50at\x68Na\x6De" ascii wide nocase
        $action0 = "\x70ow\x65rs\x68el\x6C" ascii wide nocase
        $action1 = "\x63md\x2Eex\x65" ascii wide nocase
        $action2 = "\x25CO\x4DSP\x45C%" ascii wide nocase
        $action3 = "\x63sc\x72ip\x74.e\x78e" ascii wide nocase
        $action4 = "\x77sc\x72ip\x74.e\x78e" ascii wide nocase
        $action5 = "\x6Dsh\x74a.\x65xe" ascii wide nocase
        $action6 = "\x72eg\x73vr\x332.\x65xe" ascii wide nocase
        $action7 = "\x72un\x64ll\x332.\x65xe" ascii wide nocase
        $action8 = "\x20-w\x20hi\x64de\x6E" ascii wide nocase
        $action9 = "\x20-n\x6Fp " ascii wide nocase
        $action10 = "\x20-w\x69nd\x6Fws\x74yl\x65 h\x69dd\x65n" ascii wide nocase
        $action11 = "\x20-e\x6Eco\x64ed\x63om\x6Dan\x64" ascii wide nocase
        $action12 = "\x20-e\x78ec\x75ti\x6Fnp\x6Fli\x63y \x62yp\x61ss" ascii wide nocase
        $obf0 = "\x53tr\x69ng\x5B" ascii wide nocase
        $obf1 = "\x75ne\x73ca\x70e(" ascii wide nocase
        $obf2 = "\x2Efr\x6FmC\x68ar\x43od\x65(" ascii wide nocase
        $obf3 = "\x70ar\x73eI\x6Et(" ascii wide nocase
        $obf4 = "\x2Ech\x61rC\x6Fde\x41t(" ascii wide nocase
        $obf5 = "\x2Ere\x70la\x63e(" ascii wide nocase
        $obf6 = "\x2Ejo\x69n(" ascii wide nocase
        $obf7 = "\x2Esp\x6Cit\x28" ascii wide nocase
        $obf8 = "\x2Ere\x76er\x73e(" ascii wide nocase
    condition:
        Script_Text_Reasonable and
        any of ($com*) and (any of ($win0,$win1,$win2,$win4,$win5,$win6) or any of ($call*) or 2 of ($host*)) and any of ($win*) and any of ($eval*) and any of ($ob*) and
        ((2 of ($win*) and (any of ($obf*) or any of ($file*))) or
         (any of ($host*) and any of ($call*) and (any of ($action*) or any of ($file*))) or
         (any of ($obf*) and (2 of ($ob*) or #ob2 >= 6) and ($win1 or $win2 or $win0 or $win3)))
}

rule Trojan_JS_CommandFileAutomation
{
    meta:
        description = "Host-aware COM file staging with secondary interpreter arguments, transient storage and launch"
        author = "PYAS Security"
        date = "2026-12-30"
    strings:
        $com0 = "\x41ct\x69ve\x58Ob\x6Aec\x74" ascii wide nocase
        $com1 = "\x43re\x61te\x4Fbj\x65ct\x28" ascii wide nocase
        $com2 = "\x57Sc\x72ip\x74.C\x72ea\x74eO\x62je\x63t" ascii wide nocase
        $com3 = "\x47et\x4Fbj\x65ct\x28" ascii wide nocase
        $run0 = "\x2ERu\x6E(" ascii wide nocase
        $run1 = "\x2EEx\x65c(" ascii wide nocase
        $run2 = "\x2ESh\x65ll\x45xe\x63ut\x65(" ascii wide nocase
        $run3 = "\x2ERu\x6E " ascii wide nocase
        $run4 = "\x2EEx\x65c " ascii wide nocase
        $run5 = "\x53he\x6ClE\x78ec\x75te\x20" ascii wide nocase
        $host0 = "\x57Sc\x72ip\x74.S\x68el\x6C" ascii wide nocase
        $host1 = "\x53he\x6Cl.\x41pp\x6Cic\x61ti\x6Fn" ascii wide nocase
        $host2 = "\x53cr\x69pt\x69ng\x2EFi\x6CeS\x79st\x65mO\x62je\x63t" ascii wide nocase
        $host3 = "\x41DO\x44B.\x53tr\x65am" ascii wide nocase
        $host4 = "\x4DSX\x4DL2\x2EXM\x4CHT\x54P" ascii wide nocase
        $host5 = "\x57in\x48tt\x70.W\x69nH\x74tp\x52eq\x75es\x74" ascii wide nocase
        $host6 = "\x58ML\x48TT\x50" ascii wide nocase
        $host7 = "\x57Sc\x72ip\x74.N\x65tw\x6Frk" ascii wide nocase
        $host8 = "\x47et\x53pe\x63ia\x6CFo\x6Cde\x72" ascii wide nocase
        $host9 = "\x45xp\x61nd\x45nv\x69ro\x6Eme\x6EtS\x74ri\x6Egs" ascii wide nocase
        $win0 = "\x57Sc\x72ip\x74.S\x6Cee\x70" ascii wide nocase
        $win1 = "\x57Sc\x72ip\x74.Q\x75it" ascii wide nocase
        $win2 = "\x57Sc\x72ip\x74.S\x63ri\x70tF\x75ll\x4Eam\x65" ascii wide nocase
        $win3 = "\x57Sc\x72ip\x74.A\x72gu\x6Den\x74s" ascii wide nocase
        $win4 = "\x57Sc\x72ip\x74[" ascii wide nocase
        $win5 = "\x57Sc\x72ip\x74.S\x63ri\x70tN\x61me" ascii wide nocase
        $win6 = "\x57Sc\x72ip\x74.C\x72ea\x74eO\x62je\x63t" ascii wide nocase
        $win7 = "\x57Sc\x72ip\x74.N\x65tw\x6Frk" ascii wide nocase
        $stage0 = "\x70ow\x65rs\x68el\x6C" ascii wide nocase
        $stage1 = "\x63md\x2Eex\x65" ascii wide nocase
        $stage2 = "\x25CO\x4DSP\x45C%" ascii wide nocase
        $stage3 = "\x63sc\x72ip\x74.e\x78e" ascii wide nocase
        $stage4 = "\x77sc\x72ip\x74.e\x78e" ascii wide nocase
        $stage5 = "\x6Dsh\x74a.\x65xe" ascii wide nocase
        $stage6 = "\x72eg\x73vr\x332.\x65xe" ascii wide nocase
        $stage7 = "\x72un\x64ll\x332.\x65xe" ascii wide nocase
        $stage8 = "\x20-w\x20hi\x64de\x6E" ascii wide nocase
        $stage9 = "\x20-n\x6Fp " ascii wide nocase
        $stage10 = "\x20-w\x69nd\x6Fws\x74yl\x65 h\x69dd\x65n" ascii wide nocase
        $stage11 = "\x20-e\x6Eco\x64ed\x63om\x6Dan\x64" ascii wide nocase
        $stage12 = "\x20-e\x78ec\x75ti\x6Fnp\x6Fli\x63y \x62yp\x61ss" ascii wide nocase
        $file0 = "\x47et\x53pe\x63ia\x6CFo\x6Cde\x72(2" ascii wide nocase
        $file1 = "\x25TE\x4DP%" ascii wide nocase
        $file2 = "\x25AP\x50DA\x54A%" ascii wide nocase
        $file3 = "\x25TM\x50%" ascii wide nocase
        $file4 = "\x2ESa\x76eT\x6FFi\x6Ce" ascii wide nocase
        $file5 = "\x2Ere\x73po\x6Ese\x42od\x79" ascii wide nocase
        $file6 = "\x47et\x54em\x70Na\x6De" ascii wide nocase
        $file7 = "\x2ECr\x65at\x65Te\x78tF\x69le" ascii wide nocase
        $file8 = "\x41DO\x44B.\x53tr\x65am" ascii wide nocase
        $file9 = "\x2ESp\x65ci\x61lF\x6Fld\x65rs" ascii wide nocase
        $file10 = "\x45xp\x61nd\x45nv\x69ro\x6Eme\x6EtS\x74ri\x6Egs" ascii wide nocase
        $file11 = "\x2EOp\x65nT\x65xt\x46il\x65" ascii wide nocase
        $file12 = "\x2EFi\x6CeE\x78is\x74s" ascii wide nocase
        $file13 = "\x25US\x45RP\x52OF\x49LE\x25" ascii wide nocase
        $file14 = "\x2EDe\x6Cet\x65Fi\x6Ce" ascii wide nocase
        $file15 = "\x2EGe\x74Ab\x73ol\x75te\x50at\x68Na\x6De" ascii wide nocase
        $payload0 = "\x2Eex\x65" ascii wide nocase
        $payload1 = "\x2Edl\x6C" ascii wide nocase
        $payload2 = "\x2Eps\x31" ascii wide nocase
        $payload3 = "\x2Ejs" ascii wide nocase
        $payload4 = "\x2Evb\x73" ascii wide nocase
        $payload5 = "\x2Esc\x72" ascii wide nocase
        $payload6 = "\x2Eba\x74" ascii wide nocase
        $payload7 = "\x2Ecm\x64" ascii wide nocase
        $payload8 = "\x2Eln\x6B" ascii wide nocase
        $web0 = "\x68tt\x70:/\x2F" ascii wide nocase
        $web1 = "\x68tt\x70s:\x2F/" ascii wide nocase
        $web2 = "\x41DO\x44B.\x53tr\x65am" ascii wide nocase
        $web3 = "\x2Ere\x73po\x6Ese\x42od\x79" ascii wide nocase
        $web4 = "\x2Ere\x73po\x6Ese\x54ex\x74" ascii wide nocase
        $web5 = "\x2Ese\x6Ed(" ascii wide nocase
        $web6 = "\x2ESa\x76eT\x6FFi\x6Ce" ascii wide nocase
        $web7 = "\x2EOp\x65n(\x22GE\x54\x22" ascii wide nocase
        $web8 = "\x2EOp\x65n(\x22PO\x53T\x22" ascii wide nocase
        $web9 = "\x44ow\x6Elo\x61dS\x74ri\x6Eg" ascii wide nocase
        $web10 = "\x44ow\x6Elo\x61dF\x69le" ascii wide nocase
        $do0 = "\x65va\x6C(" ascii wide nocase
        $do1 = "\x65va\x6C (" ascii wide nocase
        $do2 = "\x6Eew\x20Fu\x6Ect\x69on\x28" ascii wide nocase
        $do3 = "\x6Eew\x20Fu\x6Ect\x69on\x20(" ascii wide nocase
        $do4 = "\x46un\x63ti\x6Fn(\x22re\x74ur\x6E" ascii wide nocase
        $do5 = "\x63on\x73tr\x75ct\x6Fr(\x22re\x74ur\x6E" ascii wide nocase
        $wipe0 = "\x44el\x65te\x46il\x65" ascii wide nocase
        $wipe1 = "\x2EDe\x6Cet\x65(" ascii wide nocase
        $wipe2 = "\x2EDe\x6Cet\x65 " ascii wide nocase
        $wipe3 = "\x2EDe\x6Cet\x65Fo\x6Cde\x72" ascii wide nocase
        $wipe4 = "\x52eg\x57ri\x74e" ascii wide nocase
        $wipe5 = "\x43re\x61te\x53ho\x72tc\x75t" ascii wide nocase
        $wipe6 = "\x2ECo\x70yF\x69le" ascii wide nocase
        $wipe7 = "\x2EGe\x74Fi\x6Ce(" ascii wide nocase
        $wipe8 = "\x53cr\x69pt\x69ng\x2EDi\x63ti\x6Fna\x72y" ascii wide nocase
        $wipe9 = "\x2EMo\x76eF\x69le" ascii wide nocase
        $hold0 = "\x57Sc\x72ip\x74.S\x6Cee\x70" ascii wide nocase
        $hold1 = "\x57Sc\x72ip\x74.Q\x75it" ascii wide nocase
        $hold2 = "\x20-n\x6Fp" ascii wide nocase
        $hold3 = "\x20-w\x20hi\x64de\x6E" ascii wide nocase
        $hold4 = "\x20-e\x6Ec " ascii wide nocase
        $hold5 = "\x20-e\x70 b\x79pa\x73s" ascii wide nocase
        $hold6 = "\x2C0,\x66al\x73e" ascii wide nocase
        $hold7 = "\x2C 0\x2C f\x61ls\x65" ascii wide nocase
        $hold8 = "\x2C0,\x74ru\x65" ascii wide nocase
        $hold9 = "\x2C 0\x2C t\x72ue" ascii wide nocase
        $hold10 = "\x2C0)" ascii wide nocase
        $hold11 = "\x2C 0\x29" ascii wide nocase
    condition:
        Script_Text_Reasonable and
        any of ($com*) and any of ($run*) and any of ($host*) and any of ($win*) and any of ($file*) and any of ($payload*) and
        ((2 of ($web*) and any of ($stage*) and (any of ($wipe*) or any of ($hold*))) or
         (2 of ($file*) and any of ($hold*) and 2 of ($wipe*) and any of ($do*)) or
         (2 of ($stage*) and any of ($hold*) and (any of ($do*) or 2 of ($web*))))
}


rule Trojan_VBS_ScriptHostTransform
{
    meta:
        description = "Shell automation combined with repeated hexadecimal character assembly, formatted number conversion and indirect control"
    strings:
        $create = "C\x72eateObject" ascii wide nocase
        $shell = "W\x53cript.Shell" ascii wide nocase
        $run = ".\x52un" ascii wide nocase
        $a = "C\x68r\x28" ascii wide nocase
        $b = "C\x68rW\x28" ascii wide nocase
        $swap = "R\x65place\x28" ascii wide nocase
        $hex = "&H" ascii wide nocase
        $call = "C\x61ll " ascii wide nocase
        $fmt1 = "F\x6FrmatCurrency" ascii wide nocase
        $fmt2 = "F\x6FrmatDateTime" ascii wide nocase
        $fmt3 = "F\x6FrmatNumber" ascii wide nocase
        $fmt4 = "F\x6FrmatPercent" ascii wide nocase
        $err = "O\x6E Error Resume Next" ascii wide nocase
        $late = "G\x65tObject\x28" ascii wide nocase
        $read = "R\x65adAll" ascii wide nocase
        $decode = "U\x6Eicode.GetString" ascii wide nocase
        $loop = "W\x68ile " ascii wide nocase
    condition:
        Script_Text_Reasonable and $create and $shell and $run and $loop and
        #a + #b >= 4 and #hex >= 4 and
        ((2 of ($fmt*) and (#call >= 6 or #swap >= 4)) or
         ($decode and ($swap or $read) and #call >= 6) or
         ($err and $late and #call >= 15 and #swap >= 4 and $b))
}


rule Trojan_JS_ConditionalArrayEvaluator
{
    meta:
        description = "Conditional compilation in WSH with array reversal followed by runtime evaluation"
    strings:
        $legacy = "c\x63_on" ascii wide nocase
        $host = "W\x53cript" ascii wide nocase
        $rev = ".\x72everse\x28\x29" ascii wide nocase
        $run = "e\x76al\x28" ascii wide nocase
        $merge = ".\x6Aoin\x28" ascii wide nocase
        $count = ".\x6Cength" ascii wide nocase
        $test = "@if" ascii wide nocase
        $end = "@end" ascii wide nocase
        $flip = ".\x73plit\x28" ascii wide nocase
    condition:
        Script_Text_Reasonable and $legacy and $host and $rev and $run and
        (($merge and $count) or ($test and $end) or ($flip and #rev >= 2))
}

rule Trojan_VBS_ShellDecoderChain
{
    meta:
        description = "Script automation combining indirect evaluation, shell launch and multi-stage text decoding"
    strings:
        $create = "C\x72eateObject" ascii wide nocase
        $shell = "W\x53cript.Shell" ascii wide nocase
        $run = ".\x52un" ascii wide nocase
        $call = "C\x61ll " ascii wide nocase
        $w = "C\x68rW\x28" ascii wide nocase
        $a = "C\x68r\x28" ascii wide nocase
        $convert = "&H" ascii wide nocase
        $rep = "R\x65place" ascii wide nocase
        $split = "S\x70lit" ascii wide nocase
        $mid = "M\x69d\x28" ascii wide nocase
        $eval = "E\x76al\x28" ascii wide nocase
        $eval2 = "E\x76al " ascii wide nocase
        $exec = "E\x78ecuteGlobal" ascii wide nocase
        $err = "O\x6E Error" ascii wide nocase
        $loop = "W\x68ile" ascii wide nocase
        $rng = "R\x61ndomize" ascii wide nocase
        $ob1 = "F\x6FrmatCurrency" ascii wide nocase
        $ob2 = "F\x6FrmatDateTime" ascii wide nocase
        $ob3 = "F\x6FrmatPercent" ascii wide nocase
        $ob4 = "F\x6FrmatNumber" ascii wide nocase
    condition:
        Script_Text_Reasonable and $create and $shell and $run and #call >= 3 and
        $loop and $convert and ($w or $a) and
        ((($eval or $eval2 or $exec) and
          (($rep and ($split or $mid or $rng)) or ($w and $a and $err))) or
         (#call >= 12 and 2 of ($ob*) and $rep and $w and $a))
}
