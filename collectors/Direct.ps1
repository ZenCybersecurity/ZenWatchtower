#requires -Version 7.5
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$WarningPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
[Console]::InputEncoding = [Text.UTF8Encoding]::new($false)
. "$PSScriptRoot/Entra.ps1"
. "$PSScriptRoot/Graph.ps1"
. "$PSScriptRoot/LogAnalytics.ps1"
. "$PSScriptRoot/Sentinel.ps1"
. "$PSScriptRoot/Azure.ps1"
$handler = [Net.Http.HttpClientHandler]::new()
$handler.AllowAutoRedirect = $false
$handler.UseProxy = $false
$handler.UseCookies = $false
$http = [Net.Http.HttpClient]::new($handler)
$http.Timeout = [TimeSpan]::FromSeconds(35)
$http.MaxResponseContentBufferSize = 16000000
$tokens = @{}
function Send-Bounded($Request) {
    $response = $null
    try {
        $response = $http.SendAsync($Request).GetAwaiter().GetResult()
        if (!$response.IsSuccessStatusCode) {
            if ([int]$response.StatusCode -eq 401) {$tokens.Clear()}
            throw ([string][int]$response.StatusCode)
        }
        $body = $response.Content.ReadAsStringAsync().GetAwaiter().GetResult()
        $reply = ConvertFrom-Json -AsHashtable -DateKind String -InputObject $body -Depth 64
        if ($reply -isnot [Collections.IDictionary] -or $reply.Contains('error')) {throw 'partial'}
        return $reply
    } finally {
        if ($null -ne $response) {$response.Dispose()}
        $Request.Dispose()
    }
}
function Invoke-Source($Job) {
    $resource = [string]$Job.api
    if ($resource -cnotin @('https://graph.microsoft.com','https://management.azure.com','https://api.loganalytics.azure.com')) {throw 'scope'}
    $uri = [Uri]$Job.url
    if ($uri.GetLeftPart([UriPartial]::Authority) -cne $resource -or $uri.UserInfo -or $uri.Fragment) {throw 'scope'}
    if ($Job.tenant -notmatch '^[a-f0-9-]{36}$') {throw 'scope'}
    switch ($resource) {
        'https://graph.microsoft.com' {Test-GraphRead $uri $Job.body}
        'https://management.azure.com' {Test-AzureRead $uri $Job.body}
        'https://api.loganalytics.azure.com' {Test-LogQuery $uri $Job.body}
    }
    $method = [Net.Http.HttpMethod]::Get
    if ($null -ne $Job.body) {
        if ($uri.AbsolutePath -notmatch '^/v1/workspaces/[a-f0-9-]{36}/query$|^/providers/Microsoft.ResourceGraph/resources$') {throw 'scope'}
        $method = [Net.Http.HttpMethod]::Post
    }
    $token = Get-AppToken $Job.app $resource $Job.tenant
    $req = [Net.Http.HttpRequestMessage]::new($method,$uri)
    $req.Headers.Authorization = [Net.Http.Headers.AuthenticationHeaderValue]::new('Bearer',$token)
    if ($null -ne $Job.body) {
        $req.Content = [Net.Http.StringContent]::new((ConvertTo-Json -InputObject $Job.body -Compress -Depth 10),[Text.Encoding]::UTF8,'application/json')
    }
    return Send-Bounded $req
}
while ($null -ne ($line = [Console]::ReadLine())) {
    try {
        $job = ConvertFrom-Json -InputObject $line -AsHashtable -DateKind String -Depth 24
        $data = Invoke-Source $job
        $out = ConvertTo-Json -InputObject @{data=$data} -Depth 70 -Compress
    } catch {
        $code = $_.Exception.Message
        if ($code -notmatch '^(?:[345][0-9]{2}|partial|scope|auth|expired|credential)$') {$code='transport'}
        $out = ConvertTo-Json -InputObject @{error=$code} -Compress
    }
    [Console]::WriteLine($out)
    $line=$job=$data=$out=$null
    $Error.Clear()
}
$http.Dispose()
