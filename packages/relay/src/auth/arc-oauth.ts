import express from 'express';
import { authorizationHandler } from '@modelcontextprotocol/sdk/server/auth/handlers/authorize.js';
import { tokenHandler } from '@modelcontextprotocol/sdk/server/auth/handlers/token.js';
import { clientRegistrationHandler } from '@modelcontextprotocol/sdk/server/auth/handlers/register.js';
import { revocationHandler } from '@modelcontextprotocol/sdk/server/auth/handlers/revoke.js';
import { RelayOAuthProvider,SCOPES,type ProviderDeps } from './provider.js';

// SDK mcpAuthRouter assumes root-relative OAuth endpoints; explicitly bind
// the same SDK handlers to ARC's issuer paths instead of leaking BRC routes.
export function createArcOAuthRouter(deps:Pick<ProviderDeps,'store'|'currentUserId'|'renderLogin'|'renderConsent'|'onSecurityEvent'>,publicOrigin:string){
 const origin=new URL(publicOrigin);
 if(origin.protocol!=='https:'||origin.origin!==publicOrigin)throw Error('canonical_https_origin_required');
 const issuer=publicOrigin+'/arc',resource=issuer+'/mcp';
 const provider=new RelayOAuthProvider({...deps,issuer,resource,allowedResources:[resource],consentPath:'/arc/auth/consent',tokenService:'arc'});
 const metadata={
  issuer,authorization_endpoint:issuer+'/authorize',token_endpoint:issuer+'/token',
  registration_endpoint:issuer+'/register',revocation_endpoint:issuer+'/revoke',
  response_types_supported:['code'],grant_types_supported:['authorization_code','refresh_token'],
  token_endpoint_auth_methods_supported:['none','client_secret_post'],
  revocation_endpoint_auth_methods_supported:['none','client_secret_post'],
  code_challenge_methods_supported:['S256'],scopes_supported:SCOPES,
  authorization_response_iss_parameter_supported:true,
 };
 const router=express.Router();
 router.get('/.well-known/oauth-authorization-server/arc',(_req,res)=>res.json(metadata));
 router.use('/arc/authorize',authorizationHandler({provider}));
 router.use('/arc/token',tokenHandler({provider}));
 router.use('/arc/register',clientRegistrationHandler({clientsStore:provider.clientsStore}));
 router.use('/arc/revoke',revocationHandler({provider}));
 return {router,provider,metadata};
}
