/* MIT License

Copyright (c) 2025 Brad Schick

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

import {
   Entity,
   Service,
   type DataUpdateCallback,
   type EntityItem,
   type EntityRecord,
   type UpdateData,
   type WhereCallback,
} from 'electrodb';
import { DynamoDBClient } from '@aws-sdk/client-dynamodb';
import { CHALLENGE_TTL_SECS } from './consts';

const client = new DynamoDBClient({
   region: 'us-east-1',
});

export const Users = new Entity(
   {
      model: {
         entity: 'user',
         version: '1',
         service: 'quickcrypt',
      },
      attributes: {
         userId: {
            type: 'string',
            required: true,
         },
         userName: {
            type: 'string',
            required: true,
         },
         userCredEnc: {
            type: 'string',
            required: false,
         },
         userCredEncOld: {
            type: 'string',
            required: false,
         },
         lastCredentialId: {
            type: 'string',
            required: false,
         },
         userCredPubKey: {
            type: 'string',
            required: true,
         },
         recoveryPubKey: {
            type: 'string',
            required: false,
         },
         prf: {
            type: 'boolean',
            required: false,
         },
         verified: {
            type: 'boolean',
            default: () => false,
            required: true,
         },
         recovered: {
            type: 'number',
            default: () => 0,
            required: true,
         },
         authCount: {
            type: 'number',
            default: () => 0,
            required: true,
         },
         passkeySetVersion: {
            type: 'number',
            default: () => 0,
            required: true,
         },
         createdAt: {
            type: 'number',
            default: () => Date.now(),
            // should not be modified after created
            readOnly: true,
         },
         expiresAt: {
            type: 'number',
            required: false,
         },
      },
      indexes: {
         byUserId: {
            pk: {
               field: 'pk',
               cast: 'string',
               composite: ['userId'],
               casing: 'none',
            },
         },
      },
   },
   {
      table: 'Users',
      client,
   },
);

export const Authenticators = new Entity(
   {
      model: {
         entity: 'authenticator',
         version: '1',
         service: 'quickcrypt',
      },
      attributes: {
         userId: {
            type: 'string',
            required: true,
         },
         credentialId: {
            type: 'string',
            required: true,
         },
         description: {
            type: 'string',
            required: false,
         },
         credentialPublicKey: {
            type: 'string',
            required: true,
         },
         credentialDeviceType: {
            type: 'string',
            required: true,
         },
         credentialBackedUp: {
            type: 'boolean',
            required: false,
         },
         transports: {
            type: 'set',
            items: 'string',
            default: () => [],
            required: false,
         },
         userVerified: {
            type: 'boolean',
            required: false,
         },
         origin: {
            type: 'string',
            required: true,
         },
         aaguid: {
            type: 'string',
            required: false,
         },
         attestationObject: {
            type: 'string',
            required: false,
         },
         userCredEnc: {
            type: 'string',
            required: false,
         },
         createdAt: {
            type: 'number',
            default: () => Date.now(),
            // should not be modified after created
            readOnly: true,
         },
         lastLogin: {
            type: 'number',
            required: false,
         },
      },
      indexes: {
         byUserId: {
            pk: {
               field: 'pk',
               cast: 'string',
               composite: ['userId'],
               casing: 'none',
            },
            sk: {
               field: 'sk',
               cast: 'string',
               composite: ['credentialId'],
               casing: 'none',
            },
         },
      },
   },
   {
      table: 'Authenticators',
      client,
   },
);

export const AccountService = new Service({ users: Users, authenticators: Authenticators });

export const Invitables = new Entity(
   {
      model: {
         entity: 'invitable',
         version: '1',
         service: 'quickcrypt',
      },
      attributes: {
         invitableId: {
            type: 'string',
            required: true,
         },
         userId: {
            type: 'string',
            required: true,
         },
         description: {
            type: 'string',
            required: false,
         },
         createdAt: {
            type: 'number',
            default: () => Date.now(),
            // should not be modified after created
            readOnly: true,
         },
      },
      indexes: {
         byUserId: {
            pk: {
               field: 'pk',
               cast: 'string',
               composite: ['userId'],
               casing: 'none',
            },
            sk: {
               field: 'sk',
               cast: 'string',
               composite: ['invitableId'],
               casing: 'none',
            },
         },
         byInvitableId: {
            index: 'invitableid-index',
            pk: {
               field: 'invitableId',
               composite: ['invitableId'],
               cast: 'string',
               casing: 'none',
            },
         },
      },
   },
   {
      table: 'Invitables',
      client,
   },
);

export const Challenges = new Entity(
   {
      model: {
         entity: 'challenge',
         version: '1',
         service: 'quickcrypt',
      },
      attributes: {
         challenge: {
            type: 'string',
            required: true,
         },
         purpose: {
            type: ['reg', 'add', 'auth', 'recover', 'confirm', 'prfupgrade', 'api', 'words'] as const,
            required: true,
            readOnly: true,
         },
         userId: {
            type: 'string',
            required: true,
            readOnly: true,
         },
         binding: {
            type: 'string',
            readOnly: true,
         },
         expiresAt: {
            type: 'number',
            // Needs unix time, so convert from MS to S
            default: () => Math.floor(Date.now() / 1000) + CHALLENGE_TTL_SECS,
            required: true,
            readOnly: true,
         },
      },
      indexes: {
         byChallenge: {
            pk: {
               field: 'pk',
               cast: 'string',
               composite: ['purpose', 'challenge'],
               casing: 'none',
            },
         },
      },
   },
   {
      table: 'Challenges',
      client,
   },
);

export const AuthEvents = new Entity(
   {
      model: {
         entity: 'event',
         version: '1',
         service: 'quickcrypt',
      },
      attributes: {
         event: {
            type: 'string',
            required: true,
         },
         userId: {
            type: 'string',
            required: true,
         },
         when: {
            type: 'number',
            default: () => Date.now(),
            // should not be modified after created
            readOnly: true,
         },
         credentialId: {
            type: 'string',
            required: false,
         },
      },
      indexes: {
         byUser: {
            pk: {
               field: 'pk',
               cast: 'string',
               composite: ['userId'],
               casing: 'none',
            },
            sk: {
               field: 'sk',
               cast: 'number',
               composite: ['when'],
            },
         },
      },
   },
   {
      table: 'Events',
      client,
   },
);

export const AAGUIDs = new Entity(
   {
      model: {
         entity: 'aaguid',
         version: '1',
         service: 'quickcrypt',
      },
      attributes: {
         aaguid: {
            type: 'string',
            required: true,
         },
         name: {
            type: 'string',
            required: true,
         },
         lightIcon: {
            type: 'string',
            required: true,
         },
         darkIcon: {
            type: 'string',
            required: true,
         },
      },
      indexes: {
         byAAGUID: {
            pk: {
               field: 'pk',
               cast: 'string',
               composite: ['aaguid'],
               casing: 'none',
            },
         },
      },
   },
   {
      table: 'AAGUIDs',
      client,
   },
);

export type UnverifiedUserItem = EntityItem<typeof Users>;
export type ChallengeItem = EntityItem<typeof Challenges>;
export type AuthItem = EntityItem<typeof Authenticators>;
export type InvitableItem = EntityItem<typeof Invitables>;
export type VerifiedUserItem = EntityRecord<typeof Users> & {
   lastCredentialId?: string;
};
export type UsersWhere = WhereCallback<string, string, string, typeof Users.schema, EntityRecord<typeof Users>>;
export type UsersUpdate = DataUpdateCallback<
   string,
   string,
   string,
   typeof Users.schema,
   UpdateData<string, string, string, typeof Users.schema>
>;
