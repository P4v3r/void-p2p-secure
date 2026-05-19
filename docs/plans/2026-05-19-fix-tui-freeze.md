# Fix TUI Freeze After First Message

> **Per implementare:** usa systematic-debugging per ogni task.

**Goal:** Fixare il freeze della TUI dopo il primo messaggio e rendere l'invio messaggi non bloccante per il loop bubbletea.

**Root cause:** `listenIncoming` e `listenStatus` sono comandi bubbletea one-shot mai ri-registrati dopo l'esecuzione. Inoltre `pc.Send()` viene chiamato in modo sincrono dentro il loop di Update.

**Architettura fix:** Ri-emettere i comandi `listenIncoming`/`listenStatus` nei rispettivi case della Update, e spostare `pc.Send()` in una goroutine dedicata con channel per i messaggi in uscita.

---

### Task 1: Ri-registrare `listenIncoming` nella Update

**Files:**
- Modify: `internal/tui/model.go:140-143`

**Step 1: Aggiungere ri-registrazione nel case `incomingMsg`**

Nel case `incomingMsg` della `Update()`, dopo aver processato il messaggio, appendere `listenIncoming(m.incomingMsgs)` ai `cmds`.

```go
case incomingMsg:
    m.messages = append(m.messages, DisplayMessage(msg))
    m.viewport.SetContent(renderMessages(m.messages, m.width))
    m.viewport.GotoBottom()
    cmds = append(cmds, listenIncoming(m.incomingMsgs))
```

**Step 2: Stessa cosa per `statusUpdateMsg`**

```go
case statusUpdateMsg:
    m.statusMsg = string(msg)
    cmds = append(cmds, listenStatus(m.statusUpdates))
```

**Step 3: Build e verifica compilazione**

```bash
go build ./...
```

---

### Task 2: Spostare `pc.Send()` fuori dal loop bubbletea con goroutine + channel

**Files:**
- Modify: `cmd/veil/main.go` (funzione `runChat`)

**Step 1: Creare un `outgoingCh` channel buffered**

Prima delle callback `OnSendMessage` e `OnCommand`, creare il channel:

```go
outgoingCh := make(chan []byte, 100)
```

**Step 2: Avviare goroutine che consuma `outgoingCh`**

```go
go func() {
    for {
        select {
        case <-ctx.Done():
            return
        case data := <-outgoingCh:
            if err := pc.Send(data); err != nil {
                // Silently drop; the message was already echoed locally
            }
        }
    }
}()
```

**Step 3: Modificare `OnSendMessage` per usare `outgoingCh`**

Invece di chiamare `pc.Send(wireOut)` direttamente, inviare a `outgoingCh`:

```go
m.OnSendMessage = func(text string) {
    if peerPubKey == "" {
        return
    }
    msg := message.NewText(text)
    wire, err := msg.Encode()
    if err != nil {
        return
    }
    ciphertext, err := crypto.EncryptToPeer(wire, peerPubKey)
    if err != nil {
        return
    }
    secure := &message.SecureMessage{Ciphertext: ciphertext}
    wireOut, _ := message.MarshalWire(secure)
    // Non-blocking send to outgoing channel
    select {
    case outgoingCh <- wireOut:
    default:
    }
    m.AddMessage(tui.DisplayMessage{From: "Tu", Body: text, Timestamp: time.Now()})
}
```

**Step 4: Build e verifica compilazione**

```bash
go build ./...
```

---

### Task 3: Build finale e verifica

**Step 1: Build**

```bash
go build -o veil ./cmd/veil
```

**Step 2: Verifica compilazione**

```bash
go vet ./...
```

---

### Task 4: Commit

```bash
git add internal/tui/model.go cmd/veil/main.go
git commit -m "fix: re-register bubbletea listeners and move pc.Send to goroutine"
```
