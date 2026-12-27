rule workflow_dumps_runner_secrets
{
    meta:
        description = "A CI workflow reads runner memory or dumps every secret"
        severity = "critical"
        reference = "wfx-loot"

    strings:
        $mem = "/proc/" ascii
        $maps = "/maps" ascii
        $runner = "Runner.Worker" ascii
        $tojson = "toJSON(secrets)" ascii nocase

    condition:
        filesize < 1MB and ($tojson or ($mem and $maps and $runner))
}
