import {
  ApplicationConfig,
  ChangeDetectionStrategy,
  Component,
  provideBrowserGlobalErrorListeners,
  provideZonelessChangeDetection,
} from '@angular/core';
import { provideHttpClient, withFetch, withInterceptors } from '@angular/common/http';
import { RouterOutlet, Routes, provideRouter, withComponentInputBinding } from '@angular/router';
import { demoInterceptors, demoProviders } from './demo/demo-mode';
import { Shell } from './shell';

const routes: Routes = [
  {
    path: '',
    component: Shell,
    children: [
      { path: '', pathMatch: 'full', redirectTo: 'casos' },
      { path: 'casos', loadComponent: () => import('./pages/cases').then((m) => m.CasesPage) },
      { path: 'casos/:id', loadComponent: () => import('./pages/case').then((m) => m.CasePage) },
    ],
  },
  { path: '**', redirectTo: 'casos' },
];

export const appConfig: ApplicationConfig = {
  providers: [
    provideBrowserGlobalErrorListeners(),
    provideZonelessChangeDetection(),
    provideHttpClient(withFetch(), withInterceptors(demoInterceptors)),
    provideRouter(routes, withComponentInputBinding()),
    ...demoProviders,
  ],
};

@Component({
  selector: 'app-root',
  imports: [RouterOutlet],
  template: `<router-outlet />`,
  changeDetection: ChangeDetectionStrategy.OnPush,
})
export class App {}
