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
import { inject, Service } from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import type { ComponentType } from '@angular/cdk/portal';
import { MatDialog, type MatDialogConfig, type MatDialogRef } from '@angular/material/dialog';
import { AuthenticatorService, AuthEvent } from './authenticator.service';

// Dialogs opened here close when the session ends. Open every dialog that shows or holds session data here.
@Service()
export class SessionDialogService {
   private readonly _dialog = inject(MatDialog);
   private readonly _openDialogs = new Set<MatDialogRef<unknown>>();

   constructor() {
      inject(AuthenticatorService)
         .on([AuthEvent.Logout, AuthEvent.Forget])
         .pipe(takeUntilDestroyed())
         .subscribe(() => {
            for (const dialogRef of this._openDialogs) {
               dialogRef.close();
            }
         });
   }

   open<T, D>(component: ComponentType<T>, config?: MatDialogConfig<D>): MatDialogRef<T> {
      const dialogRef = this._dialog.open(component, config);
      this._openDialogs.add(dialogRef);
      dialogRef.afterClosed().subscribe(() => this._openDialogs.delete(dialogRef));
      return dialogRef;
   }
}
