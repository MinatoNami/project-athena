rule pth_hook_runs_encoded_payload
{
    meta:
        description = "A .pth-style start-up line decodes and runs a hidden payload"
        severity = "critical"
        reference = "agent-framework 1.26.1 and 1.26.2"

    strings:
        $import = "import " ascii
        $exec = "exec(" ascii
        $b64 = "b64decode(" ascii
        $zlib = "zlib.decompress(" ascii
        $marshal = "marshal.loads(" ascii

    condition:
        filesize < 1MB and $import at 0 and $exec and any of ($b64, $zlib, $marshal)
}

rule python_spawns_shell_from_encoded_blob
{
    meta:
        description = "Python source runs a decoded blob through a shell or subprocess"
        severity = "high"

    strings:
        $b64 = "base64.b64decode(" ascii
        $sub1 = "subprocess.Popen(" ascii
        $sub2 = "os.system(" ascii
        $sub3 = "subprocess.run(" ascii
        $exec = "exec(" ascii

    condition:
        filesize < 5MB and $b64 and $exec and any of ($sub*)
}
