import { Component, signal } from '@angular/core';
import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import DOMPurify, { type Config } from 'dompurify';
import { bufferToBase64URLString } from '@qcrypt/crypto';
import { SvgInlineDirective } from './svg-inline.directive';
import { FLOW_SVG_HASHES } from '../flow.config';

@Component({
   standalone: true,
   imports: [SvgInlineDirective],
   template: `<div [svgInline]="url()"></div>`,
})
class HostComponent {
   readonly url = signal('/test.svg');
}

const SAMPLE_SVG =
   '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 100 100">' +
   '<rect width="100" height="100" fill="red"/></svg>';

// Records the hash the directive will expect, in the same format it computes,
// and returns the bytes to flush as the HTTP response.
async function registerHash(url: string, svg: string): Promise<ArrayBuffer> {
   const bytes = new TextEncoder().encode(svg);
   const digest = await crypto.subtle.digest('SHA-256', bytes);
   FLOW_SVG_HASHES[url] = `sha256-${bufferToBase64URLString(digest)}`;
   return bytes.buffer;
}

describe('SvgInlineDirective', () => {
   let fixture: ComponentFixture<HostComponent>;
   let httpController: HttpTestingController;

   beforeEach(async () => {
      await TestBed.configureTestingModule({
         imports: [HostComponent],
         providers: [provideHttpClient(), provideHttpClientTesting()],
      }).compileComponents();
      // The fixture renders and requests the host's URL during a test's first await, so a test with a different
      // URL sets it before awaiting
      fixture = TestBed.createComponent(HostComponent);
      httpController = TestBed.inject(HttpTestingController);
   });

   afterEach(() => httpController.verify());

   const waitForSvg = () =>
      vi.waitFor(
         () => {
            const svg = fixture.nativeElement.querySelector('svg') as SVGSVGElement | null;
            expect(svg).toBeTruthy();
            return svg!;
         },
         { timeout: 5000 },
      );

   it('verifies the hash, then inserts a <svg> child', async () => {
      const buf = await registerHash('/test.svg', SAMPLE_SVG);
      fixture.detectChanges();

      const req = httpController.expectOne('/test.svg');
      expect(req.request.responseType).toBe('arraybuffer');
      req.flush(buf);

      const svg = await waitForSvg();
      expect(svg.getAttribute('viewBox')).toBe('0 0 100 100');
      expect(svg.getAttribute('width')).toBe('100%');
      expect(svg.getAttribute('height')).toBe('100%');
   });

   it('replaces the existing SVG when the URL changes', async () => {
      const buf1 = await registerHash('/test.svg', SAMPLE_SVG);
      fixture.detectChanges();
      httpController.expectOne('/test.svg').flush(buf1);
      await vi.waitFor(
         () => expect(fixture.nativeElement.querySelector('svg')?.getAttribute('viewBox')).toBe('0 0 100 100'),
         { timeout: 5000 },
      );

      const buf2 = await registerHash(
         '/other.svg',
         '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 50 50"></svg>',
      );
      fixture.componentInstance.url.set('/other.svg');
      fixture.detectChanges();
      httpController.expectOne('/other.svg').flush(buf2);

      await vi.waitFor(
         () => expect(fixture.nativeElement.querySelector('svg')?.getAttribute('viewBox')).toBe('0 0 50 50'),
         { timeout: 5000 },
      );
      const host: HTMLElement = fixture.nativeElement.querySelector('div');
      expect(host.querySelectorAll('svg').length).toBe(1);
   });

   it('refuses to insert when the bytes do not match the recorded hash', async () => {
      await registerHash('/test.svg', SAMPLE_SVG);
      const errorSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
      fixture.detectChanges();

      // Flush different bytes than were hashed.
      const tampered = new TextEncoder().encode(SAMPLE_SVG.replace('red', 'blue')).buffer;
      httpController.expectOne('/test.svg').flush(tampered);

      await vi.waitFor(() => expect(errorSpy).toHaveBeenCalled(), { timeout: 5000 });
      errorSpy.mockRestore();

      const host: HTMLElement = fixture.nativeElement.querySelector('div');
      expect(host.querySelector('svg')).toBeNull();
   });

   it('refuses to insert when the URL has no recorded hash', async () => {
      const errorSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
      // Never registered in FLOW_SVG_HASHES.
      fixture.componentInstance.url.set('/unregistered.svg');
      fixture.detectChanges();

      // Well-formed SVG, but the path has no hash on record.
      httpController.expectOne('/unregistered.svg').flush(new TextEncoder().encode(SAMPLE_SVG).buffer);

      await vi.waitFor(() => expect(errorSpy).toHaveBeenCalled(), { timeout: 5000 });
      errorSpy.mockRestore();

      const host: HTMLElement = fixture.nativeElement.querySelector('div');
      expect(host.querySelector('svg')).toBeNull();
   });

   it('inserts nothing when sanitizing returns no fragment', async () => {
      const buf1 = await registerHash('/test.svg', SAMPLE_SVG);
      fixture.detectChanges();
      httpController.expectOne('/test.svg').flush(buf1);
      await waitForSvg();

      // vi.spyOn types an overloaded method by its last overload, which returns a string
      const sanitizeSpy = vi
         .spyOn(DOMPurify as { sanitize: (dirty: string, cfg: Config) => DocumentFragment | null }, 'sanitize')
         .mockReturnValue(null);
      const errorSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
      const buf2 = await registerHash('/other.svg', SAMPLE_SVG);
      fixture.componentInstance.url.set('/other.svg');
      fixture.detectChanges();
      httpController.expectOne('/other.svg').flush(buf2);

      await vi.waitFor(() => expect(sanitizeSpy).toHaveBeenCalled(), { timeout: 5000 });
      const errorCount = errorSpy.mock.calls.length;
      sanitizeSpy.mockRestore();
      errorSpy.mockRestore();

      expect(errorCount).toBe(0);
      const host: HTMLElement = fixture.nativeElement.querySelector('div');
      expect(host.querySelector('svg')).toBeNull();
   });

   it('strips active content and external <use>, keeps internal use/defs/data-target', async () => {
      const dirty =
         '<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink" viewBox="0 0 10 10">' +
         '<script>globalThis.__pwn = true;</script>' +
         '<defs><path id="g" d="M0 0h1v1H0z"/></defs>' +
         '<use xlink:href="http://evil.example/x.svg#a"/>' +
         '<use href="http://evil.example/y.svg#b"/>' +
         '<g class="qc-clickable" data-target="01" onclick="globalThis.__pwn = true">' +
         '<use xlink:href="#g"/></g></svg>';
      fixture.componentInstance.url.set('/danger.svg');
      const buf = await registerHash('/danger.svg', dirty);
      fixture.detectChanges();
      httpController.expectOne('/danger.svg').flush(buf);

      const svg = await waitForSvg();
      expect(svg.querySelector('script')).toBeNull();
      expect(svg.querySelector('[onclick]')).toBeNull();

      // Custom tweak: <use> is re-allowed (DOMPurify drops it by default), but
      // only same-document (#id) refs. The one internal glyph survives with its
      // ref; both external <use> (xlink:href and plain href) are gone.
      const uses = svg.querySelectorAll('use');
      expect(uses.length).toBe(1);
      expect(uses[0].getAttribute('xlink:href') ?? uses[0].getAttribute('href')).toBe('#g');
      expect(svg.outerHTML).not.toContain('evil.example');
      expect(svg.querySelector('[data-target="01"]')).toBeTruthy();
   });

   it('removes a <script> element and an on* (script) attribute', async () => {
      const dirty =
         '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10">' +
         '<script>globalThis.__pwn = true;</script>' +
         '<rect width="10" height="10" onload="globalThis.__pwn = true"/>' +
         '</svg>';
      fixture.componentInstance.url.set('/script.svg');
      const buf = await registerHash('/script.svg', dirty);
      fixture.detectChanges();
      httpController.expectOne('/script.svg').flush(buf);

      const svg = await waitForSvg();
      expect(svg.querySelector('script')).toBeNull();
      // The element survives but its event-handler attribute is gone.
      const rect = svg.querySelector('rect');
      expect(rect).toBeTruthy();
      expect(rect?.hasAttribute('onload')).toBe(false);
   });

   it('removes a <style> element and a style attribute', async () => {
      const dirty =
         '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10">' +
         '<style>rect { fill: red; }</style>' +
         '<rect width="10" height="10" style="fill: red"/>' +
         '</svg>';
      fixture.componentInstance.url.set('/style.svg');
      const buf = await registerHash('/style.svg', dirty);
      fixture.detectChanges();
      httpController.expectOne('/style.svg').flush(buf);

      const svg = await waitForSvg();
      expect(svg.querySelector('style')).toBeNull();
      // The drawing element survives but its inline style attribute is gone.
      const rect = svg.querySelector('rect');
      expect(rect).toBeTruthy();
      expect(rect?.hasAttribute('style')).toBe(false);
   });

   it('removes animation, <a>, <image>, and <foreignObject> but keeps drawing elements', async () => {
      const dirty =
         '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10">' +
         '<image href="http://evil.example/x.png" width="10" height="10"/>' +
         '<a href="http://evil.example"><circle cx="5" cy="5" r="2"/></a>' +
         '<foreignObject width="10" height="10"><div>pwn</div></foreignObject>' +
         '<rect width="10" height="10" fill="#333"><animate attributeName="fill" to="#fff"/></rect>' +
         '</svg>';
      fixture.componentInstance.url.set('/active.svg');
      const buf = await registerHash('/active.svg', dirty);
      fixture.detectChanges();
      httpController.expectOne('/active.svg').flush(buf);

      const svg = await waitForSvg();
      expect(svg.querySelector('image')).toBeNull();
      expect(svg.querySelector('a')).toBeNull();
      expect(svg.querySelector('foreignObject')).toBeNull();
      expect(svg.querySelector('animate')).toBeNull();
      expect(svg.outerHTML).not.toContain('evil.example');
      expect(svg.outerHTML).not.toContain('<div');
      // Drawing elements are untouched, including a child lifted out of a stripped <a>.
      expect(svg.querySelector('rect')).toBeTruthy();
      expect(svg.querySelector('circle')).toBeTruthy();
   });
});
