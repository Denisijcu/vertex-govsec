import { Component, OnInit, inject, signal, computed } from '@angular/core';
import { CommonModule } from '@angular/common';
import { FormsModule } from '@angular/forms';

import { MatToolbarModule } from '@angular/material/toolbar';
import { MatSidenavModule } from '@angular/material/sidenav';
import { MatCardModule } from '@angular/material/card';
import { MatFormFieldModule } from '@angular/material/form-field';
import { MatInputModule } from '@angular/material/input';
import { MatSelectModule } from '@angular/material/select';
import { MatButtonModule } from '@angular/material/button';
import { MatIconModule } from '@angular/material/icon';
import { MatProgressBarModule } from '@angular/material/progress-bar';
import { MatDividerModule } from '@angular/material/divider';
import { MatTooltipModule } from '@angular/material/tooltip';
import { MatSnackBar, MatSnackBarModule } from '@angular/material/snack-bar';
import { MatExpansionModule } from '@angular/material/expansion';

import { GovSecService } from './services/govsec.service';
import { CisaKevItem, TriageResponse } from './models/govsec.model';
import { Lang, TRANSLATIONS } from './i18n/translations';

@Component({
  selector: 'app-root',
  standalone: true,
  imports: [
    CommonModule,
    FormsModule,
    MatToolbarModule,
    MatSidenavModule,
    MatCardModule,
    MatFormFieldModule,
    MatInputModule,
    MatSelectModule,
    MatButtonModule,
    MatIconModule,
    MatProgressBarModule,
    MatDividerModule,
    MatTooltipModule,
    MatSnackBarModule,
    MatExpansionModule,
  ],
  templateUrl: './app.html',
  styleUrl: './app.scss',
})
export class App implements OnInit {
  private readonly service = inject(GovSecService);
  private readonly snackBar = inject(MatSnackBar);

  lang = signal<Lang>('es');
  t = computed(() => TRANSLATIONS[this.lang()]);

  query = signal('');
  ransomware = signal('ALL');
  limit = signal(25);

  cves = signal<CisaKevItem[]>([]);
  loadingList = signal(false);
  loadingTriage = signal(false);
  selectedCveId = signal<string | null>(null);
  triageResult = signal<TriageResponse | null>(null);
  errorMsg = signal<string | null>(null);
  guideOpen = signal(false);

  totalCount = computed(() => this.cves().length);
  ransomCount = computed(() => this.cves().filter((c) => c.known_ransomware === 'Known').length);
  vendorCount = computed(() => new Set(this.cves().map((c) => c.vendor_project)).size);
  latestDate = computed(() => this.cves()[0]?.date_added ?? '—');

  ngOnInit(): void {
    this.loadCves();
  }

  toggleLang(): void {
    this.lang.update((c) => (c === 'es' ? 'en' : 'es'));
  }

  loadCves(): void {
    this.loadingList.set(true);
    this.errorMsg.set(null);

    this.service.getCves(this.query(), this.ransomware(), this.limit()).subscribe({
      next: (res) => {
        this.cves.set(res.items);
        this.loadingList.set(false);
      },
      error: () => {
        this.errorMsg.set(this.t().errApi);
        this.loadingList.set(false);
      },
    });
  }

  applyPreset(preset: 'ransomware' | 'rce' | 'microsoft' | 'fortinet' | 'reset'): void {
    if (preset === 'reset') {
      this.query.set('');
      this.ransomware.set('ALL');
      this.notify(this.t().toastReset);
    } else if (preset === 'ransomware') {
      this.query.set('');
      this.ransomware.set('Known');
      this.notify(this.t().toastRansom);
    } else if (preset === 'rce') {
      this.query.set('remote code execution');
      this.ransomware.set('ALL');
    } else if (preset === 'microsoft') {
      this.query.set('Microsoft');
      this.ransomware.set('ALL');
    } else if (preset === 'fortinet') {
      this.query.set('Fortinet');
      this.ransomware.set('ALL');
    }
    this.loadCves();
  }

  clearSearch(): void {
    this.query.set('');
    this.loadCves();
  }

  triggerTriage(item: CisaKevItem): void {
    this.selectedCveId.set(item.cve_id);
    this.loadingTriage.set(true);
    this.triageResult.set(null);
    this.errorMsg.set(null);

    this.service.runTriage(item.cve_id).subscribe({
      next: (res) => {
        this.triageResult.set(res);
        this.loadingTriage.set(false);
        this.notify(`${this.t().toastTriageOk} ${item.cve_id}`);
      },
      error: () => {
        this.errorMsg.set(this.t().errTriage);
        this.loadingTriage.set(false);
      },
    });
  }

  copyHash(hash: string): void {
    navigator.clipboard.writeText(hash);
    this.notify(this.t().toastHashCopied);
  }

  exportTriageJson(): void {
    const res = this.triageResult();
    if (!res?.triage) return;

    const payload = {
      exported_at: new Date().toISOString(),
      source: 'Vertex-GovSec (Vertex Coders LLC)',
      record_hash_sha256: res.record_hash,
      triage: res.triage,
    };

    const filename = `govsec-${res.triage.cve_id}.json`;
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
    this.notify(`${this.t().toastExported} ${filename}`);
  }

  toggleGuide(): void {
    this.guideOpen.update((v) => !v);
  }

  private notify(msg: string): void {
    this.snackBar.open(msg, 'OK', { duration: 2800, horizontalPosition: 'end', verticalPosition: 'bottom' });
  }
}