function Test-AzureRead($Uri,$Body) {
    if ($Uri.AbsolutePath -match '^/subscriptions/[a-f0-9-]{36}$' -and $null -eq $Body) {return}
    if ($Uri.AbsolutePath -eq '/providers/Microsoft.ResourceGraph/resources' -and $Body.query -and $Body.subscriptions) {return}
    Test-IncidentRead $Uri $Body
}
