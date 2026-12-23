function Test-GraphRead($Uri,$Body) {
    if ($null -ne $Body -or $Uri.AbsolutePath -notin @(
        '/v1.0/roleManagement/directory/roleAssignments',
        '/v1.0/auditLogs/signIns','/v1.0/auditLogs/directoryAudits',
        '/v1.0/security/alerts_v2')) {throw 'scope'}
}
