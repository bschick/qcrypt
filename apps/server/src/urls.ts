/* MIT License

Copyright (c) 2026 Brad Schick

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE. */

import type { APIGatewayProxyEventV2 } from 'aws-lambda';
import { base64Decode, NotFoundError, ParamError } from './utils';
import type { UnverifiedUserItem, VerifiedUserItem } from './models';
import type { Response } from './server';
export type QParams = Record<string, string>;
export const INTERNAL_VERSION = 0;

// Every origin that serves the web client: production, test, and the local dev server
const RP_ORIGINS = ['https://quickcrypt.org', 'https://test.quickcrypt.org', 'https://t1.quickcrypt.org:4200'];
export type Method = 'GET' | 'POST' | 'PUT' | 'DELETE' | 'PATCH';
export type Version = typeof INTERNAL_VERSION | 1;

type AuthorizedHandler = (httpDetails: HttpDetails, verifiedUser: VerifiedUserItem) => Promise<Response>;
type ChallengeHandler = (httpDetails: HttpDetails, unverifiedUser: UnverifiedUserItem) => Promise<Response>;
type OpenHandler = (httpDetails: HttpDetails) => Promise<Response>;

// authorize means the route needs a session cookie and CSRF token. proof is the userCred proof
// form the route takes. consistentRead reads the cookie's user and session passkey consistently.
type Route =
   | { authorize: true; proof: 'nonce' | 'challenge'; consistentRead?: boolean; handler: AuthorizedHandler }
   | { authorize: false; proof: 'challenge'; handler: ChallengeHandler }
   | { authorize: false; proof: 'none'; handler: OpenHandler };

export type HttpDetails = {
   name: string;
   method: Method;
   path: string;
   rawQueryString: string;
   rpID: string;
   rpOrigin: string;
   route: Route;
   resources: Record<string, string | undefined>;
   params: QParams;
   // biome-ignore lint/suspicious/noExplicitAny: request bodies are arbitrary JSON
   body: Record<string, any>;
   rawBody: string;
   version: Version;
   checkCsrf: boolean;
   cookie?: string;
   userAgent?: string;
};

type HandlerInfo = {
   name: string;
   pattern: URLPattern;
   version: Version;
   checkCsrf?: boolean;
} & Route;

export type MethodMap = Record<Method, HandlerInfo[]>;

export const Patterns = {
   regOptions: new URLPattern({
      pathname: '/v:ver/reg/options',
   }),
   regVerify: new URLPattern({
      pathname: '/v:ver/reg/verify',
   }),
   authOptions: new URLPattern({
      pathname: '/v:ver/auth/options',
   }),
   authVerify: new URLPattern({
      pathname: '/v:ver/auth/verify',
   }),
   user: new URLPattern({
      pathname: `/v:ver/user`,
   }),
   recover: new URLPattern({
      pathname: `/v:ver/recover`,
   }),
   recover3: new URLPattern({
      pathname: `/v:ver/recover3`,
   }),
   recover3Key: new URLPattern({
      pathname: `/v:ver/recover3/key`,
   }),
   recoverConfirm: new URLPattern({
      pathname: `/v:ver/recover/confirm`,
   }),
   recoverVerify: new URLPattern({
      pathname: '/v:ver/recover/verify',
   }),
   prfUpgradeOptions: new URLPattern({
      pathname: '/v:ver/prfupgrade/options',
   }),
   prfUpgradeVerify: new URLPattern({
      pathname: '/v:ver/prfupgrade/verify',
   }),
   session: new URLPattern({
      pathname: `/v:ver/session`,
   }),
   // Must search options and verify before passkey/:authid
   passkeyOptions: new URLPattern({
      pathname: `/v:ver/passkeys/options`,
   }),
   // Must seach options and verify before passkey/:authid
   passkeyVerify: new URLPattern({
      pathname: `/v:ver/passkeys/verify`,
   }),
   passkey: new URLPattern({
      pathname: `/v:ver/passkeys/:credid`,
   }),

   // Sender Link patterns
   invitables: new URLPattern({
      pathname: `/v:ver/invitables/:invid`,
   }),
   // Internal only URLS (not allowed through Cloudfront)
   munge: new URLPattern({
      pathname: '/v:ver/munge',
   }),
   loadaaguids: new URLPattern({
      pathname: '/v:ver/loadaaguids',
   }),
   consistency: new URLPattern({
      pathname: '/v:ver/consistency',
   }),
   cleanuptestusers: new URLPattern({
      pathname: '/v:ver/cleanuptestusers',
   }),
};

export function matchEvent(event: APIGatewayProxyEventV2, methodMap: MethodMap): HttpDetails {
   if (!event?.requestContext?.http || !event.headers?.['x-passkey-rpid']) {
      throw new ParamError('invalid request, missing context');
   }

   const rpID = event.headers['x-passkey-rpid'];
   let rpOrigin = `https://${rpID}`;
   if (event.headers['x-passkey-port']) {
      rpOrigin += `:${event.headers['x-passkey-port']}`;
   }
   if (!RP_ORIGINS.includes(rpOrigin)) {
      throw new ParamError('invalid request, unsupported origin');
   }

   const method = event.requestContext.http.method.toUpperCase() as Method;
   const path = event.requestContext.http.path;
   // console.log(`${method} ${path}`);

   const handlerInfos: HandlerInfo[] = methodMap[method] ?? [];

   // rpID and therefore hostname is constrained to *.quickcrypt.org by cloudfront
   for (const handerInfo of handlerInfos) {
      const match = handerInfo.pattern.exec({
         hostname: rpID,
         pathname: path,
      });

      // Compared as a canonical string because Number() accepts non-canonical forms
      if (match && match.pathname.groups.ver === String(handerInfo.version)) {
         // biome-ignore lint/suspicious/noExplicitAny: request bodies are arbitrary JSON
         let body: Record<string, any> = {};
         let rawBody = '';
         if ('body' in event) {
            rawBody = event.body ?? '';
            // Uncomment for debugging
            // console.log(`raw body: ${rawBody}`);

            try {
               if (event.isBase64Encoded) {
                  rawBody = new TextDecoder().decode(base64Decode(rawBody));
               }
               body = JSON.parse(rawBody);
               if (body === null || typeof body !== 'object' || Array.isArray(body)) {
                  throw new Error('body is not a json object');
               }
            } catch (err) {
               console.error(err);
               throw new ParamError('invalid json in body');
            }
         }

         const params = (event.queryStringParameters ?? {}) as QParams;
         const cookie: string | undefined = event.headers.cookie;
         const userAgent: string | undefined = event.headers['user-agent'];

         // Uncomment for debugging
         // console.log('resources: ' + JSON.stringify(params));
         // console.log('params: ' + JSON.stringify(match.pathname.groups));
         // console.log('body: ' + JSON.stringify(body));

         return {
            name: handerInfo.name,
            method,
            path,
            rawQueryString: event.rawQueryString || '',
            rpID,
            rpOrigin,
            route: handerInfo,
            checkCsrf: !(handerInfo.checkCsrf === false), // true or undefined make it required
            resources: match.pathname.groups,
            version: handerInfo.version,
            params,
            body,
            rawBody,
            cookie,
            userAgent,
         };
      }
   }

   throw new NotFoundError(`invalid request, no ${method} ${path} handler`);
}
