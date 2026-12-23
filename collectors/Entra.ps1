# PowerShell 7.5+. All token traffic and caching stays inside this worker.
function ConvertTo-Url64([byte[]]$Bytes) {
    [Convert]::ToBase64String($Bytes).TrimEnd('=').Replace('+','-').Replace('/','_')
}
function New-Assertion($App, $Endpoint) {
    $cert = [Security.Cryptography.X509Certificates.X509CertificateLoader]::LoadPkcs12(
        [Convert]::FromBase64String($App.pfx), $App.password,
        [Security.Cryptography.X509Certificates.X509KeyStorageFlags]::EphemeralKeySet)
    $key = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($cert)
    try {
        $now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
        $header = @{alg='PS256';typ='JWT';'x5t#S256'=(ConvertTo-Url64 ($cert.GetCertHash('SHA256')))}
        $body = @{iss=$App.id;sub=$App.id;aud=$Endpoint;jti=[Guid]::NewGuid().ToString();nbf=($now-30);exp=($now+300);iat=$now}
        $payload = (ConvertTo-Url64 ([Text.Encoding]::UTF8.GetBytes(($header|ConvertTo-Json -Compress)))) + '.' +
                   (ConvertTo-Url64 ([Text.Encoding]::UTF8.GetBytes(($body|ConvertTo-Json -Compress))))
        $sig = $key.SignData([Text.Encoding]::ASCII.GetBytes($payload),[Security.Cryptography.HashAlgorithmName]::SHA256,[Security.Cryptography.RSASignaturePadding]::Pss)
        return $payload + '.' + (ConvertTo-Url64 $sig)
    } finally { $key.Dispose(); $cert.Dispose() }
}
function Get-AppToken($App, $Audience, $Tenant) {
    $cacheKey = "$Tenant/$($App.id)/$Audience"
    $now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    if ([long]$App.expires -le $now) {throw 'expired'}
    if ($tokens.ContainsKey($cacheKey) -and $tokens[$cacheKey].until -gt $now) {
        return $tokens[$cacheKey].value
    }
    $endpoint = "https://login.microsoftonline.com/$Tenant/oauth2/v2.0/token"
    $form = [Collections.Generic.Dictionary[string,string]]::new()
    $form.Add('client_id',$App.id)
    $form.Add('grant_type','client_credentials')
    $form.Add('scope',$Audience + '/.default')
    if ($App.mode -eq 'certificate') {
        $form.Add('client_assertion_type','urn:ietf:params:oauth:client-assertion-type:jwt-bearer')
        $form.Add('client_assertion',(New-Assertion $App $endpoint))
    } elseif ($App.mode -eq 'secret') {
        $form.Add('client_secret',$App.secret)
    } else {throw 'credential'}
    $req = [Net.Http.HttpRequestMessage]::new([Net.Http.HttpMethod]::Post,$endpoint)
    $req.Content = [Net.Http.FormUrlEncodedContent]::new($form)
    $reply = Send-Bounded $req
    if (!$reply.access_token -or $reply.token_type -ine 'Bearer') {throw 'auth'}
    $tokens[$cacheKey] = @{until=($now+[long]$reply.expires_in-180);value=$reply.access_token}
    return $reply.access_token
}
