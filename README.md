# MDE-EPConfigExplorer

Strumento PowerShell per **documentare e confrontare la configurazione Endpoint Protection di Microsoft Defender for Endpoint**.

Collegandosi alle API Microsoft con un'App Registration, legge tutte le policy di protezione endpoint del tenant: antivirus, firewall, ASR, EDR, App Control e baseline Defender. Per ognuna riporta impostazioni, gruppi assegnati e canale di gestione, e aggiunge i dati di Defender for Endpoint (device group, tag, indicatori). Il risultato è un **report HTML unico, autonomo e navigabile**.

Lo stesso report si può reimportare come **baseline** per confrontarlo con la configurazione attuale del tenant o con un altro export, e vedere esattamente **cosa è stato aggiunto, rimosso o modificato**.

> Lo strumento è **in sola lettura**: esegue esclusivamente chiamate `GET` e non modifica nulla nel tenant.

![Dashboard del report](docs/screenshots/dashboard-dark.png)

---

## Indice

- [Anteprima](#anteprima)
- [Funzionalità](#funzionalità)
- [Requisiti](#requisiti)
- [Configurazione dell'App Registration](#configurazione-dellapp-registration)
- [Utilizzo: interfaccia grafica (Windows)](#utilizzo-interfaccia-grafica-windows)
- [Utilizzo: riga di comando (macOS, Linux, Windows)](#utilizzo-riga-di-comando-macos-linux-windows)
- [Cosa viene raccolto](#cosa-viene-raccolto)
- [Il report HTML](#il-report-html)
- [Il confronto](#il-confronto)
- [Sicurezza](#sicurezza)
- [Limiti noti](#limiti-noti)
- [Personalizzazione](#personalizzazione)
- [Risoluzione dei problemi](#risoluzione-dei-problemi)
- [Licenza](#licenza)

---

## Anteprima

> Le immagini e i report demo usano **dati fittizi** (tenant `contoso-demo`), generati solo a scopo dimostrativo.

| Dashboard (tema chiaro) | Dettaglio policy |
|---|---|
| ![Dashboard tema chiaro](docs/screenshots/dashboard-light.png) | ![Dettaglio policy](docs/screenshots/policy-detail.png) |
| **Assegnazioni per gruppo** | **Tutte le impostazioni, filtrabili ed esportabili in CSV** |
| ![Assegnazioni per gruppo](docs/screenshots/groups.png) | ![Tutte le impostazioni](docs/screenshots/settings.png) |

**Report delle differenze**

![Report differenze](docs/screenshots/diff.png)

### Provare i report demo

Nella cartella [`docs/demo`](docs/demo) ci sono report reali generati dallo script con dati fittizi:

| File | Contenuto |
|---|---|
| [`demo-export.html`](docs/demo/demo-export.html) | Export della configurazione (baseline) |
| [`demo-export-current.html`](docs/demo/demo-export-current.html) | Export della stessa configurazione dopo alcune modifiche |
| [`demo-diff.html`](docs/demo/demo-diff.html) | Report delle differenze tra i due export |

Scaricali e aprili nel browser. GitHub mostra il codice sorgente dei file HTML invece di visualizzarli. Il confronto si può anche rigenerare senza credenziali:

```bash
pwsh ./MDE-EPConfigExplorer.ps1 -Compare -Baseline ./docs/demo/demo-export.html -Other ./docs/demo/demo-export-current.html -Open
```

## Funzionalità

- **Export HTML navigabile**: un singolo file `.html`, senza dipendenze esterne, consultabile offline e condivisibile. Ha una dashboard con grafici, tema chiaro e scuro, filtri combinabili, ricerca globale ed export CSV.
- **Visibilità delle assegnazioni**: per ogni policy mostra gruppi inclusi ed esclusi, "Tutti i dispositivi" o "Tutti gli utenti" e i filtri di assegnazione. Per ogni gruppo mostra quali policy riceve. Evidenzia anche le policy non assegnate.
- **Confronto configurazioni**: tra una baseline e il tenant attuale, oppure tra due export. Le differenze riguardano policy, impostazioni, assegnazioni, device group, tag e indicatori.
- **Report delle differenze** esportabile in HTML.
- **Due modalità d'uso**: interfaccia grafica WinForms su Windows e riga di comando multipiattaforma, adatta anche a esecuzioni pianificate.
- **Verifica permessi integrata**: legge i ruoli presenti nel token e segnala quelli mancanti.

## Requisiti

| Modalità | Sistema | PowerShell |
|---|---|---|
| Interfaccia grafica | Windows 10/11, Windows Server | Windows PowerShell 5.1 oppure PowerShell 7.x |
| Riga di comando | Windows, macOS, Linux | PowerShell 7.x (su Windows anche 5.1) |

Non servono moduli aggiuntivi: lo script usa solo `Invoke-RestMethod` e le librerie .NET standard.

Su macOS PowerShell 7 si installa con `brew install powershell`.

Serve inoltre un'**App Registration** in Microsoft Entra ID con i permessi descritti di seguito.

## Configurazione dell'App Registration

### Permessi richiesti

Tutti di tipo **Application permissions** e con **admin consent**.

| API | Permesso | A cosa serve |
|---|---|---|
| Microsoft Graph | `DeviceManagementConfiguration.Read.All` | Policy Endpoint security, Settings Catalog, baseline Defender, profili legacy, assegnazioni e filtri di assegnazione |
| Microsoft Graph | `Group.Read.All` *(oppure `GroupMember.Read.All`)* | Tradurre l'ID dei gruppi assegnati nel loro nome |
| WindowsDefenderATP | `Machine.Read.All` | Inventario dispositivi: device group, tag, stato onboarding, sensore e antivirus |
| WindowsDefenderATP | `Ti.Read.All` | Indicatori personalizzati (IoC) |

Se mancano i permessi `WindowsDefenderATP`, l'export funziona comunque e riporta solo le policy Intune. Le sezioni MDE risultano "non raccolte" e compare un avviso.

### Procedura

1. **Microsoft Entra admin center** → *Identity* → *Applications* → *App registrations* → **New registration**.
   - Nome: ad esempio `MDE-EPConfigExplorer`.
   - Supported account types: *Accounts in this organizational directory only*.
   - Redirect URI: nessuno.
2. Dalla pagina **Overview** annotare:
   - *Directory (tenant) ID* → **Tenant ID**
   - *Application (client) ID* → **Application ID**
3. **API permissions** → *Add a permission*:
   - **Microsoft Graph** → *Application permissions* → `DeviceManagementConfiguration.Read.All`, `Group.Read.All`
   - **APIs my organization uses** → cercare `WindowsDefenderATP` → *Application permissions* → `Machine.Read.All`, `Ti.Read.All`
4. Cliccare **Grant admin consent for &lt;tenant&gt;**. Serve il ruolo Global Administrator o Privileged Role Administrator. Tutti i permessi devono risultare *Granted*.
5. **Certificates & secrets** → *Client secrets* → **New client secret**. Copiare subito il campo **Value**, non il *Secret ID*.
6. Verificare la configurazione con il pulsante **Verifica connessione e permessi** (GUI) o con `-TestAccess` (CLI).

> Dopo aver concesso nuovi permessi possono servire alcuni minuti prima che compaiano nel token.

## Utilizzo: interfaccia grafica (Windows)

```powershell
powershell.exe -ExecutionPolicy Bypass -File .\MDE-EPConfigExplorer.ps1
```

Se il file è stato scaricato da Internet, eseguire prima `Unblock-File .\MDE-EPConfigExplorer.ps1`.

L'interfaccia ha tre schede e un pannello di log condiviso.

### 1. Export configurazione

1. Inserire **Tenant ID**, **Application (client) ID** e **Client Secret**.
2. Scegliere i contenuti da raccogliere:
   - Policy Endpoint security / Settings Catalog / Baseline Defender
   - Profili legacy (template Endpoint security precedenti e profili Device configuration)
   - Defender for Endpoint: device group, tag, stato AV e sensore
   - Elenco completo dei dispositivi (nei tenant molto grandi rende il file più pesante)
   - Indicatori personalizzati (IoC)
3. Scegliere la cartella di destinazione (default `Documenti\MDE-EP-Exports`).
4. **Verifica connessione e permessi** (facoltativo) e poi **Genera export HTML**.

### 2. Confronto configurazioni

1. Selezionare l'export **baseline**.
2. Scegliere il termine di confronto:
   - **Configurazione attuale del tenant**: usa le credenziali della scheda Export e raccoglie gli stessi contenuti presenti nella baseline. Volendo, salva anche l'export attuale.
   - **Un altro export HTML**: confronto tra due file, anche senza credenziali.
3. **Esegui confronto**. Le differenze appaiono in una tabella colorata (verde = aggiunto, rosso = rimosso, giallo = modificato), filtrabile per testo e per tipo di modifica. Con un doppio clic su una riga si apre il dettaglio completo.
4. **Esporta differenze in HTML** per salvare il report.

### 3. Permessi API

Riepilogo dei permessi necessari e della procedura di configurazione, consultabile senza uscire dallo strumento.

## Utilizzo: riga di comando (macOS, Linux, Windows)

```bash
# Verifica autenticazione e permessi
pwsh ./MDE-EPConfigExplorer.ps1 -TestAccess -TenantId <tenant> -AppId <app>

# Export HTML (con -Open viene aperto nel browser al termine)
pwsh ./MDE-EPConfigExplorer.ps1 -Export -TenantId <tenant> -AppId <app> -Open

# Confronto di una baseline con la configurazione attuale del tenant
pwsh ./MDE-EPConfigExplorer.ps1 -Compare -Baseline ./MDE-EP-Config_xxx.html -TenantId <tenant> -AppId <app> -Open

# Confronto tra due export (non servono credenziali)
pwsh ./MDE-EPConfigExplorer.ps1 -Compare -Baseline ./vecchio.html -Other ./nuovo.html -Open
```

Su macOS o Linux, se lo script viene avviato senza parametri, mostra la guida rapida.

### Parametri

| Parametro | Descrizione |
|---|---|
| `-Export` | Genera l'export HTML della configurazione |
| `-Compare` | Confronta `-Baseline` con il tenant attuale oppure con `-Other` |
| `-TestAccess` | Verifica autenticazione, ruoli presenti nel token e accesso alle API |
| `-TenantId` | Tenant ID o dominio (`contoso.onmicrosoft.com`) |
| `-AppId` | Application (client) ID |
| `-ClientSecret` | Client secret. **Sconsigliato** perché resta nella cronologia della shell: vedi sotto |
| `-OutputFolder` | Cartella dei report (default `~/Documents/MDE-EP-Exports`) |
| `-Baseline` | Export HTML di riferimento |
| `-Other` | Secondo export HTML da confrontare |
| `-NoLegacy` | Esclude i profili legacy |
| `-NoMachines` | Esclude l'inventario dispositivi MDE |
| `-NoMachineList` | Mantiene i riepiloghi MDE ma non l'elenco dei singoli dispositivi |
| `-NoIndicators` | Esclude gli indicatori (IoC) |
| `-Open` | Apre il report nel browser predefinito |

### Credenziali

In ordine di priorità:

1. parametri `-TenantId`, `-AppId`, `-ClientSecret`;
2. variabili d'ambiente `MDE_TENANT_ID`, `MDE_APP_ID`, `MDE_CLIENT_SECRET`;
3. richiesta interattiva. Il secret viene digitato senza essere mostrato a video.

### Codici di uscita

| Codice | Significato |
|---|---|
| `0` | Operazione completata; nel confronto: nessuna differenza |
| `1` | Errore (autenticazione, file non valido, ecc.) |
| `2` | Confronto completato con differenze |

Grazie ai codici di uscita si può pianificare un confronto periodico con la baseline approvata, tramite cron, launchd o Utilità di pianificazione, e ricevere un avviso in caso di modifiche.

## Cosa viene raccolto

Il perimetro è **esclusivamente la componente Endpoint Protection**.

### Policy Intune / MDE Security Settings Management

| Origine | Categoria nel report |
|---|---|
| Endpoint security → Antivirus (incluse esclusioni, Defender Update controls, Windows Security experience) | Antivirus |
| Endpoint security → Firewall (incluse regole firewall) | Firewall |
| Endpoint security → Attack surface reduction (regole ASR, Device control, Exploit protection, Web protection, App & browser isolation) | Attack Surface Reduction |
| Endpoint security → Endpoint detection and response | Endpoint Detection and Response |
| Endpoint security → App Control for Business | App Control for Business |
| Security baseline per Microsoft Defender for Endpoint | Security Baseline (Defender) |
| Policy Settings Catalog senza template che contengono impostazioni Defender, Firewall o SmartScreen. Delle policy miste vengono riportate **solo** queste impostazioni | Settings Catalog (Defender) |
| Template Endpoint security legacy (intents) | stessa categoria del tipo (Antivirus, Firewall, ...) |
| Device configuration → Endpoint protection (legacy) | Endpoint Protection (profilo legacy) |
| Device configuration → Microsoft Defender for Endpoint (legacy) | Endpoint Detection and Response |

Per ogni policy vengono riportati:

- nome, descrizione, template, piattaforma (Windows, macOS, Linux), date di creazione e modifica;
- **canale di gestione**: *Intune (MDM)*, *MDE Security Settings Management* o entrambi;
- **impostazioni configurate**, con il nome leggibile e il valore risolto (ad esempio *"Allow Realtime Monitoring = Allowed"* invece dell'ID tecnico). Le impostazioni annidate (regole ASR, regole firewall, gruppi di Device control) sono espanse con un percorso gerarchico;
- **assegnazioni**: gruppi inclusi ed esclusi, Tutti i dispositivi o Tutti gli utenti, filtri di assegnazione con modalità include/exclude.

### Microsoft Defender for Endpoint

- **Device group** con numero di dispositivi, ricavati dall'inventario;
- **tag** dei dispositivi con numero di dispositivi;
- distribuzione per **stato antivirus**, **stato onboarding**, **stato del sensore** e **sistema operativo**;
- **elenco dei dispositivi** (opzionale): nome, OS, device group, tag, stati, livello di esposizione, ultimo contatto;
- **indicatori personalizzati (IoC)**: tipo, valore, azione, gravità, generazione avviso, device group di destinazione, scadenza, autore.

### Esclusi volutamente

Disk encryption (BitLocker/FileVault), Account protection (LAPS, Windows Hello, Credential Guard) ed Endpoint Privilege Management non fanno parte della protezione endpoint di Defender. Si possono comunque includere: vedi [Personalizzazione](#personalizzazione).

## Il report HTML

Il report è un unico file HTML con CSS e JavaScript incorporati. Si apre in qualsiasi browser, anche offline, e non carica risorse esterne.

| Sezione | Contenuto |
|---|---|
| **Dashboard** | Indicatori principali cliccabili; grafico ad anello delle policy per categoria; copertura (assegnate o no, canale di gestione, piattaforma, profili moderni o legacy); destinazioni con più policy; ultime modifiche; stato antivirus, onboarding e sensore dei dispositivi MDE |
| **Tutte le policy** | Schede espandibili con dettagli, assegnazioni e impostazioni. Filtri combinabili per categoria (selezione multipla), piattaforma, canale di gestione, tipo di profilo e stato di assegnazione. Ordinamento per categoria, nome, ultima modifica o numero di impostazioni |
| **Tutte le impostazioni** | Tabella unica di tutte le impostazioni di tutte le policy, con filtri per colonna, ordinamento, paginazione ed **export CSV** |
| **Assegnazioni per gruppo** | Per ogni gruppo o destinazione, le policy incluse o escluse con il relativo filtro. Vista a **schede** o a **tabella** filtrabile ed esportabile |
| **Policy non assegnate** | Policy presenti ma non applicate ad alcun dispositivo |
| **Categorie** | Una voce di menu per ogni categoria (Antivirus, Firewall, ASR, EDR, ...) |
| **Device group e tag** | Grafici e tabelle dell'inventario MDE aggregato |
| **Dispositivi** | Tabella dei dispositivi con filtri per OS, device group, onboarding, sensore, antivirus ed esposizione |
| **Indicatori (IoC)** | Grafici per azione e tipo, tabella filtrabile ed esportabile |
| **Avvisi** | Errori o limitazioni incontrati durante la raccolta |

Altre caratteristiche:

- **ricerca globale** nella barra in alto (scorciatoia `/`): cerca in policy, impostazioni, valori, gruppi, indicatori e dispositivi, e mostra i risultati raggruppati;
- **termini cercati evidenziati**; nelle policy con corrispondenze solo in alcune impostazioni vengono mostrate quelle, con il pulsante "Mostra tutte";
- **valori colorati per stato**: attivo o blocco in verde, audit in giallo, disattivato in grigio;
- **tema chiaro e scuro**: rispetta la preferenza del sistema e si può cambiare con un clic;
- **export CSV** di qualsiasi tabella, con le sole righe filtrate e separatore `;` compatibile con Excel in italiano;
- **navigazione con URL** (`#cat:Antivirus`, `#groups`, `#policy:<id>`, ...): i pulsanti avanti e indietro del browser funzionano e le sezioni si possono aprire con un link diretto;
- layout adatto alla **stampa** e all'esportazione in PDF: le sezioni vengono espanse automaticamente.

### Report delle differenze

- riepilogo baseline → confronto (origine, tenant, data, numero di policy), con avviso se i tenant sono diversi;
- contatori cliccabili per tipo di modifica e grafici per area e per oggetto;
- filtri per testo, tipo di modifica (selezione multipla), area e oggetto;
- raggruppamento **per area**, **per oggetto** o **elenco** semplice;
- valori **baseline in rosso** e **attuali in verde**, affiancati;
- export CSV delle differenze filtrate.

Il file contiene anche i dati strutturati della raccolta, in formato JSON in un blocco `<script type="application/json">`. È questo blocco che permette di reimportare il report come baseline.

## Il confronto

| Elemento | Chiave di confronto | Differenze rilevate |
|---|---|---|
| Policy | categoria + nome | Policy aggiunte o rimosse; variazioni di template, piattaforma, canale di gestione, descrizione |
| Impostazioni | percorso dell'impostazione nella policy | Impostazioni aggiunte, rimosse o con valore modificato |
| Assegnazioni | tipo + destinazione + filtro | Assegnazioni aggiunte o rimosse (ad esempio un gruppo escluso nuovo, o un filtro cambiato) |
| Device group MDE | nome | Device group comparsi o scomparsi |
| Tag MDE | nome | Tag comparsi o scomparsi |
| Indicatori (IoC) | tipo + valore | Indicatori aggiunti o rimossi; variazioni di azione, gravità, titolo, avviso, scadenza, device group |

Note:

- Le policy vengono abbinate per **nome** e non per ID. Così il confronto funziona anche se una policy è stata ricreata con lo stesso nome, e anche tra **tenant diversi** (ad esempio test e produzione, oppure il confronto con una configurazione di riferimento).
- Nel confronto con il tenant attuale vengono raccolti **gli stessi contenuti della baseline**, per evitare differenze dovute a opzioni diverse.
- Il numero di dispositivi per device group o tag non viene confrontato, perché cambia continuamente e genererebbe rumore. Vengono confrontati solo i nomi.

## Sicurezza

- **Sola lettura**: solo chiamate `GET`. I permessi consigliati sono tutti `*.Read.All`.
- **Client secret**: non viene mai salvato su disco né incluso nei report. In memoria è conservato come `SecureString`. Token e credenziali vengono eliminati alla chiusura.
- **Blob di onboarding/offboarding**: nel report vengono sostituiti da `(valore nascosto, N caratteri - sha256:xxxx)`. L'hash permette comunque di rilevarne la variazione nel confronto.
- **Impostazioni di tipo segreto** (secret setting values) vengono riportate come `(valore segreto)`.
- I report contengono comunque la configurazione di sicurezza del tenant: vanno trattati come **documenti riservati**. Il `.gitignore` del repository esclude i report generati.
- Per un uso continuativo è consigliabile ruotare periodicamente il client secret e limitarne la scadenza.

## Limiti noti

Alcune configurazioni del portale Microsoft Defender **non sono esposte da API pubbliche** e quindi non possono essere esportate:

- regole di appartenenza e ordine di priorità dei **device group**: lo strumento li ricostruisce dall'inventario dispositivi, con nome e numero di membri;
- **Advanced features** (Tamper protection a livello tenant, EDR in block mode, ...);
- livello di **Automated investigation & remediation** per device group;
- **Web content filtering**, notifiche email, ruoli **RBAC** del portale Defender.

Altri aspetti:

- le policy distribuite con **Group Policy (GPO)**, **Configuration Manager** o configurate localmente non sono visibili dalle API cloud;
- il report descrive le policy **configurate e assegnate**, non lo stato di applicazione sul singolo dispositivo (successo, errore, conflitto);
- nei tenant con molte decine di migliaia di dispositivi l'elenco dispositivi rende il report pesante: in quel caso usare `-NoMachineList` o deselezionare l'opzione.

## Personalizzazione

All'inizio dello script la tabella `$script:Config` permette di adattare il perimetro:

```powershell
TemplateFamilies = @{
    'endpointSecurityAntivirus'                    = 'Antivirus'
    'endpointSecurityFirewall'                     = 'Firewall'
    'endpointSecurityAttackSurfaceReduction'       = 'Attack Surface Reduction'
    'endpointSecurityEndpointDetectionAndResponse' = 'Endpoint Detection and Response'
    'endpointSecurityApplicationControl'           = 'App Control for Business'
    # Esempi da aggiungere se necessari:
    # 'endpointSecurityDiskEncryption'             = 'Disk Encryption'
    # 'endpointSecurityAccountProtection'          = 'Account Protection'
}
```

- `DefenderSettingPattern`: espressione regolare che individua le impostazioni Defender nelle policy Settings Catalog senza template.
- `BaselinePattern`: quali baseline di sicurezza includere (default: quelle con `Defender` nel nome).
- `MdeBase` / `MdeScope`: endpoint delle API MDE, da modificare per cloud sovrani se necessario.

## Risoluzione dei problemi

| Sintomo | Causa probabile e soluzione |
|---|---|
| `AADSTS7000215: Invalid client secret` | È stato copiato il *Secret ID* invece del *Value*, oppure il secret è scaduto |
| `AADSTS90002: Tenant not found` | Tenant ID errato |
| `HTTP 403` sulle chiamate Graph o MDE | Permesso mancante o admin consent non concesso. Usare **Verifica connessione e permessi** / `-TestAccess` |
| Permessi concessi ma ancora `[MANCA]` | Attendere qualche minuto e riprovare: il token viene rigenerato a ogni operazione |
| Gruppi mostrati come `(gruppo non risolto) <id>` | Manca `Group.Read.All`, oppure il gruppo è stato eliminato ma l'assegnazione è rimasta |
| Sezioni MDE "non raccolte" | Mancano i permessi `WindowsDefenderATP`; il resto dell'export è comunque valido |
| `HTTP 429` nel log | Limitazione delle API: lo script attende e riprova da solo |
| Lo script non si avvia su Windows | `Unblock-File` sul file scaricato e avvio con `-ExecutionPolicy Bypass` |
| "Il file non è un export generato da MDE-EPConfigExplorer" | Il file non è stato generato da questo strumento oppure è stato modificato. Usare il file originale prodotto dall'export |

## Licenza

Distribuito con licenza [MIT](LICENSE).
