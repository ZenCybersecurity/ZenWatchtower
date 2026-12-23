function Test-LogQuery($Uri,$Body) {
    if ($Uri.AbsolutePath -notmatch '^/v1/workspaces/[a-f0-9-]{36}/query$' -or
        $null -eq $Body -or !$Body.query -or $Body.Count -ne 1 -or $Uri.Query) {throw 'scope'}
}
