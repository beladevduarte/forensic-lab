import { HttpInterceptorFn } from '@angular/common/http';
import { Provider } from '@angular/core';
import { demoInterceptor } from './demo-interceptor';

export const DEMO = true;
export const demoInterceptors: HttpInterceptorFn[] = [demoInterceptor];
export const demoProviders: Provider[] = [];
