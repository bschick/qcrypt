import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideHttpClientTesting } from '@angular/common/http/testing';
import { provideHttpClient, withInterceptorsFromDi } from '@angular/common/http';
import { provideRouter } from '@angular/router';
import {
   base64ToBytes,
   bytesToBase64,
   cryptoReady,
   getRandom,
   streamFromBytes,
   readStreamAll,
   encryptStream,
   PWDKeyProvider,
} from '@qcrypt/crypto';
import * as cc from '@qcrypt/crypto/consts';
import { CoreComponent } from './core.component';
import { routes } from '../qcrypt.routes';
import { AuthenticatorService } from '../services/authenticator.service';
import { KEYSTORE_DB_NAME } from '../services/keystore.service';

const SECRET = 'my secret plaintext';
const PWD = 'a password';

// Only the server reply and the password prompt are stand-ins. Login, decryption and sign out are the app's own code.
describe('clearing while a decryption is running', () => {
   let component: any;
   let fixture: ComponentFixture<CoreComponent>;
   let auth: AuthenticatorService;
   let originalFetch: typeof fetch;
   let passwordGiven: Promise<void>;

   const shown = () => (fixture.nativeElement.querySelector('#clearInput') as HTMLTextAreaElement).value;
   const settle = async () => {
      fixture.detectChanges();
      await fixture.whenStable();
      fixture.detectChanges();
   };

   beforeEach(async () => {
      await cryptoReady();
      localStorage.clear();
      sessionStorage.clear();
      const pkId = bytesToBase64(getRandom(cc.PKID_MIN_BYTES));
      const userId = bytesToBase64(getRandom(cc.USERID_BYTES));
      const userCred = bytesToBase64(getRandom(cc.USERCRED_BYTES));
      const reply = {
         verified: true,
         userId,
         userName: 'test-user',
         pkId,
         userCred,
         csrf: 'csrf',
         recoveryKeyId: 'rid',
         prf: false,
         authenticators: [
            { credentialId: pkId, description: 'laptop', lightIcon: 'a.svg', darkIcon: 'b.svg', name: 'key' },
         ],
      };
      originalFetch = window.fetch;
      window.fetch = vi.fn().mockResolvedValue({ ok: true, json: async () => reply }) as typeof fetch;

      await TestBed.configureTestingModule({
         imports: [CoreComponent],
         providers: [
            provideRouter(routes),
            provideHttpClient(withInterceptorsFromDi()),
            provideHttpClientTesting(),
            { provide: KEYSTORE_DB_NAME, useValue: 'clear-while-decrypting' },
         ],
      }).compileComponents();
      auth = TestBed.inject(AuthenticatorService);
      await (auth as any)._loginUser(reply, base64ToBytes(userCred), { userId, pkId });
      localStorage.setItem(`${userId}welcomed`, 'yup');

      fixture = TestBed.createComponent(CoreComponent);
      component = fixture.componentInstance;
      await settle();

      const keys = new PWDKeyProvider(base64ToBytes(userCred), [PWD, '']);
      const data = await readStreamAll(
         await encryptStream(streamFromBytes(new TextEncoder().encode(SECRET)), keys, {
            algs: ['X20-PLY'],
            ic: 3000000,
         }),
      );
      component.cipherArmor.set(JSON.stringify({ ct: bytesToBase64(data) }));

      let given!: () => void;
      passwordGiven = new Promise((r) => (given = r));
      component._askForPassword = async () => {
         given();
         return [PWD, ''];
      };
   });

   afterEach(() => {
      fixture.destroy();
      window.fetch = originalFetch;
   });

   it('control: sign out after decryption clears the text', async () => {
      await component.onDecrypt();
      await settle();
      expect(shown()).toBe(SECRET);
      auth.logout(true);
      await settle();
      expect(auth.hasSession()).toBe(false);
      expect(shown()).toBe('');
   });

   it('sign out during decryption leaves no text', async () => {
      const running = component.onDecrypt();
      await passwordGiven;
      auth.logout(true);
      expect(auth.hasSession()).toBe(false);
      await running;
      await settle();
      expect(shown()).toBe('');
   });

   it('control: hiding the tab after decryption clears the text', async () => {
      component.options().visClearToggle.set(true);
      await component.onDecrypt();
      await settle();
      expect(shown()).toBe(SECRET);
      const hidden = vi.spyOn(document, 'hidden', 'get').mockReturnValue(true);
      document.dispatchEvent(new Event('visibilitychange'));
      await settle();
      hidden.mockRestore();
      expect(shown()).toBe('');
   });

   it('hiding the tab during decryption leaves no text', async () => {
      component.options().visClearToggle.set(true);
      const running = component.onDecrypt();
      await passwordGiven;
      const hidden = vi.spyOn(document, 'hidden', 'get').mockReturnValue(true);
      document.dispatchEvent(new Event('visibilitychange'));
      await running;
      await settle();
      hidden.mockRestore();
      expect(shown()).toBe('');
   });
});
