function Test-IncidentRead($Uri,$Body) {
    if ($null -ne $Body -or $Uri.AbsolutePath -notmatch '^/subscriptions/[a-f0-9-]{36}/resourceGroups/[^/]+/providers/Microsoft\.OperationalInsights/workspaces/[\w-]+/providers/Microsoft\.SecurityInsights/incidents$') {throw 'scope'}
}
