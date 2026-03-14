;; title: event_security_registry
;; version: 1.0.0
;; summary: Smart contract for Event Security Registry

(define-constant CONTRACT-OWNER tx-sender)
(define-constant ERR-NOT-FOUND u404)
(define-constant ERR-UNAUTHORIZED u401)
(define-constant ERR-ALREADY-EXISTS u409)
(define-constant ERR-INVALID-INPUT u400)

(define-data-var event-counter uint u0)
(define-data-var guard-counter uint u0)

(define-map events
  { event-id: uint }
  {
    name: (string-ascii 100),
    location: (string-ascii 100),
    date: uint,
    status: (string-ascii 20),
    security-level: uint,
    created-at: uint,
    created-by: principal
  }
)

(define-map guards
  { guard-id: uint }
  {
    name: (string-ascii 50),
    event-id: uint,
    license-number: (string-ascii 30),
    status: (string-ascii 20),
    assigned-at: uint,
    assigned-by: principal
  }
)

(define-map event-incidents
  { incident-id: uint }
  {
    event-id: uint,
    description: (string-ascii 200),
    severity: uint,
    reported-at: uint,
    reported-by: principal
  }
)

(define-read-only (get-event (event-id uint))
  (map-get? events { event-id: event-id })
)

(define-read-only (get-guard (guard-id uint))
  (map-get? guards { guard-id: guard-id })
)

(define-read-only (get-event-count)
  (ok (var-get event-counter))
)

(define-public (register-event
  (name (string-ascii 100))
  (location (string-ascii 100))
  (date uint)
  (security-level uint)
)
  (let (
    (event-id (var-get event-counter))
  )
    (if (and (> (len name) u0) (> (len location) u0) (> date u0))
      (begin
        (map-set events
          { event-id: event-id }
          {
            name: name,
            location: location,
            date: date,
            status: "active",
            security-level: security-level,
            created-at: burn-block-height,
            created-by: tx-sender
          }
        )
        (var-set event-counter (+ event-id u1))
        (ok event-id)
      )
      (err ERR-INVALID-INPUT)
    )
  )
)

(define-public (assign-guard
  (guard-id uint)
  (event-id uint)
  (name (string-ascii 50))
  (license-number (string-ascii 30))
)
  (let (
    (event (map-get? events { event-id: event-id }))
  )
    (if (is-some event)
      (begin
        (map-set guards
          { guard-id: guard-id }
          {
            name: name,
            event-id: event-id,
            license-number: license-number,
            status: "assigned",
            assigned-at: burn-block-height,
            assigned-by: tx-sender
          }
        )
        (var-set guard-counter (+ guard-id u1))
        (ok guard-id)
      )
      (err ERR-NOT-FOUND)
    )
  )
)

(define-public (update-event-status
  (event-id uint)
  (new-status (string-ascii 20))
)
  (let (
    (event (map-get? events { event-id: event-id }))
  )
    (if (is-some event)
      (begin
        (map-set events
          { event-id: event-id }
          (merge (unwrap-panic event) { status: new-status })
        )
        (ok true)
      )
      (err ERR-NOT-FOUND)
    )
  )
)

(define-public (report-incident
  (event-id uint)
  (description (string-ascii 200))
  (severity uint)
)
  (let (
    (event (map-get? events { event-id: event-id }))
    (incident-id (+ (var-get event-counter) (var-get guard-counter)))
  )
    (if (is-some event)
      (begin
        (map-set event-incidents
          { incident-id: incident-id }
          {
            event-id: event-id,
            description: description,
            severity: severity,
            reported-at: burn-block-height,
            reported-by: tx-sender
          }
        )
        (ok incident-id)
      )
      (err ERR-NOT-FOUND)
    )
  )
)
