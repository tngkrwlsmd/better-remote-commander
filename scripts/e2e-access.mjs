// Only the throw-away local relay started by e2e-all may receive a test policy.
export async function grantTestDevice(base, cookie, password, client_id, csrf, id) {
  const url = new URL(base);
  if (!['localhost','127.0.0.1','[::1]'].includes(url.hostname) || !id || !client_id || !csrf)
    throw Error('A local test relay, device and client are required');
  const response = await fetch(new URL('/auth/security/access',url),{
    method:'POST',redirect:'manual',headers:{cookie,'content-type':'application/x-www-form-urlencoded'},
    body:new URLSearchParams({password,client_id,csrf,service:'brc',mode:'full',device_scope:'selected',device_ids:id})
  });
  if(response.status!==200)throw Error('Fixture policy failed with HTTP '+response.status);
}
