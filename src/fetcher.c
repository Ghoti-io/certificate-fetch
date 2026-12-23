/*
 * SPDX-License-Identifier: LGPL-3.0-only
 *
 * Copyright (C) 2026 Corey Pennycuff
 *
 * This file is part of Ghoti.io Certificate Fetch.
 *
 * Ghoti.io Certificate Fetch is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Lesser General Public License version 3 as
 * published by the Free Software Foundation.
 *
 * Ghoti.io Certificate Fetch is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or
 * FITNESS FOR A PARTICULAR PURPOSE.  See the GNU Lesser General Public License
 * for more details.
 *
 * You should have received a copy of the GNU Lesser General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

/**
 * @file
 *
 * The fetcher (fetcher.h): what a TLS configuration is given, a fetch core per
 * loop, and the ports that join the core to the dialer, the loop's timer and
 * the budget.
 *
 * Everything a suspended handshake needs runs on the loop of its connection.
 * Shared between loops: the dialer, the memory budget, the count of bytes being
 * fetched, the counts and the policy; each is safe for that by its own contract.
 * A loop's fetcher exists while it has work (a suspended handshake, a fetch, a
 * dial, a timer in flight) and is freed on its loop when it has none, so an
 * idle fetcher holds nothing, and the order of teardown is the order the
 * connections end in.
 *
 * `port_open` makes every connection there is. It fills the dial's options
 * itself and takes neither an endpoint nor a route, so there is no way through
 * here to TLS or to a proxy.
 */

#include <ghoti.io/certificate-fetch/macros.h>

#include "fetcher_internal.h"

#include "fetch/fetch.h"

#include <ghoti.io/cutil/allocator.h>
#include <ghoti.io/cutil/atomic.h>
#include <ghoti.io/cutil/loop.h>
#include <ghoti.io/cutil/mutex.h>

#include <ghoti.io/net/budget.h>
#include <ghoti.io/net/clock.h>
#include <ghoti.io/net/conn.h>
#include <ghoti.io/net/dial.h>
#include <ghoti.io/net/resolve.h>

#include <ghoti.io/tls/conn.h>

#include <stdbool.h>
#include <string.h>

#define SUSP_BUCKETS 256u

typedef struct LoopFetch LoopFetch;
typedef struct Dial Dial;
typedef struct Susp Susp;

struct GCFETCH_Fetcher {
  const GCFETCH_Allocator * base;
  GNIO_Budget * budget;
  const GNIO_Allocator * budget_alloc;
  GCFETCH_Settings settings;
  GNIO_AddressRule address_rule;
  GCFETCH_AllowFn allow;
  void * allow_user;
  GNIO_Resolver resolver; ///< The caller's; asked when `have_resolver`.
  bool have_resolver;
  bool own_resolver;
  char user_agent[GCFETCH_USER_AGENT_MAX + 1];
  GNIO_TlsFetcher fetcher;
  GCU_Atomic_Size bytes;   ///< Answer bytes being fetched, over every loop.
  GCU_Atomic_Size max_bytes; ///< Their cap, read by every loop.
  /** Over the dialer, the list of loops, and `settings` and `generation`, which
   *  gcfetch_configure() changes. */
  GCU_MUTEX_T lock;
  uint64_t generation; ///< Counts the changes of settings.
  GNIO_Dialer * dialer;
  LoopFetch * loops;
  GCFETCH_Counts counts; ///< Each member is only reached atomically.
};

struct Dial {
  Dial * next;
  Dial * prev;
  LoopFetch * lf;
  GCFETCH_ConnId id;
  GNIO_Dial * dial;     ///< Live until on_dialed returns or a cancel succeeds.
  GNIO_Conn * conn;     ///< Live from on_open until on_end.
  int closed;           ///< The core closed it: nothing is reported again.
  int in_open;
  int guard;            ///< A call into the dialer is open: not freed under it.
};

struct Susp {
  Susp * next;
  LoopFetch * lf;
  GNIO_Conn * conn;
  GTLS_Conn * handshake;
  GCFETCH_Susp * slot;
};

struct LoopFetch {
  LoopFetch * next;
  LoopFetch * prev;
  GCFETCH_Fetcher * owner;
  GCU_Loop * loop;
  GCFETCH_Core * core;
  GCU_Loop_Op timer;
  int timer_in_flight;
  int timer_cancel_asked;
  uint64_t timer_at;
  /** The settings the core has: the generation they came with, and the one
   *  URL clock a dial is given. */
  uint64_t generation;
  uint64_t url_ms;
  Dial * dials;
  size_t ndials;
  size_t nsusp;
  Susp * susp[SUSP_BUCKETS];
  unsigned depth;
  GCFETCH_CoreStats folded; ///< What of the core's counts has been added.
};

// ---- Time ---------------------------------------------------------------------

static uint64_t now_ms(void) {
  return gnio_clock_monotonic_ms(gnio_clock_system());
}

// ---- A loop's fetcher: lifetime --------------------------------------------------

static void lf_free(LoopFetch * lf) {
  GCFETCH_Fetcher * fetcher = lf->owner;
  (void)GCU_MUTEX_LOCK(fetcher->lock);
  if (lf->prev != NULL) {
    lf->prev->next = lf->next;
  } else {
    fetcher->loops = lf->next;
  }
  if (lf->next != NULL) {
    lf->next->prev = lf->prev;
  }
  // Its memory goes back under the lock: with this loop off the list another
  // thread may find nothing left and destroy @p fetcher, and the budget with it,
  // as soon as the lock is let go.
  gcfetch_core_destroy(lf->core);
  gcu_allocator_free(fetcher->budget_alloc, lf);
  (void)GCU_MUTEX_UNLOCK(fetcher->lock);
}

static int lf_idle(const LoopFetch * lf) {
  if (lf->timer_in_flight || lf->ndials != 0 || lf->nsusp != 0) {
    return 0;
  }
  GCFETCH_CoreStats st = gcfetch_core_stats(lf->core);
  return st.in_flight == 0 && st.queued == 0 && st.suspensions == 0;
}

static void timer_fired(GCU_Loop_Op * op, void * user);

// Keep the loop's timer at the core's next deadline.
static void lf_arm(LoopFetch * lf) {
  const uint64_t next = gcfetch_core_next_deadline(lf->core);
  if (next == GCFETCH_DEADLINE_NONE) {
    if (lf->timer_in_flight && !lf->timer_cancel_asked) {
      lf->timer_cancel_asked =
          gcu_loop_timer_cancel(lf->loop, &lf->timer) == GCU_LOOP_OK;
    }
    return;
  }
  if (!lf->timer_in_flight) {
    const uint64_t now = now_ms();
    const uint64_t delay = next > now ? next - now : 0;
    if (gcu_loop_timer_start(lf->loop, &lf->timer, delay) == GCU_LOOP_OK) {
      lf->timer_in_flight = 1;
      lf->timer_cancel_asked = 0;
      lf->timer_at = next;
    }
    return;
  }
  if (lf->timer_at > next && !lf->timer_cancel_asked) {
    // Due sooner than the timer fires: cancel it and start it again from the
    // callback, which the cancel makes certain.
    lf->timer_cancel_asked =
        gcu_loop_timer_cancel(lf->loop, &lf->timer) == GCU_LOOP_OK;
  }
}

static void tally(uint64_t * slot, uint64_t n) {
  if (n != 0) {
    (void)gcu_atomic_fetch_add_u64(slot, n);
  }
}

// Adds what the core has counted since this was last called.
static void lf_fold(LoopFetch * lf) {
  GCFETCH_Counts * to = &lf->owner->counts;
  const GCFETCH_CoreStats now = gcfetch_core_stats(lf->core);
  const GCFETCH_CoreStats * was = &lf->folded;
  tally(&to->asked, now.asked - was->asked);
  tally(&to->answered, now.answered - was->answered);
  tally(&to->unavailable, now.unavailable - was->unavailable);
  tally(&to->abandoned, now.abandoned - was->abandoned);
  tally(&to->dials, now.dials - was->dials);
  tally(&to->shared, now.shared - was->shared);
  tally(&to->fetch_timeouts, now.late - was->late);
  tally(&to->url_timeouts, now.urls_late - was->urls_late);
  lf->folded = now;
}

static void lf_enter(LoopFetch * lf) {
  lf->depth++;
}

// The outermost call out of the fetcher re-arms the timer and frees a loop's
// fetcher that has nothing left to do; @p lf is not used after it.
static void lf_leave(LoopFetch * lf) {
  if (--lf->depth != 0) {
    return;
  }
  lf_fold(lf);
  lf_arm(lf);
  if (lf_idle(lf)) {
    lf_free(lf);
  }
}

static void timer_fired(GCU_Loop_Op * op, void * user) {
  LoopFetch * lf = user;
  const int ran = op->result.status == GCU_LOOP_OK;
  lf->timer_in_flight = 0;
  lf->timer_cancel_asked = 0;
  lf_enter(lf);
  if (ran) {
    gcfetch_core_tick(lf->core, now_ms());
  }
  lf_leave(lf);
}

// ---- Ports: the budget, the calendar --------------------------------------------

static int port_charge(void * ctx, size_t bytes) {
  LoopFetch * lf = ctx;
  GCFETCH_Fetcher * fetcher = lf->owner;
  const size_t before = gcu_atomic_size_fetch_add(&fetcher->bytes, bytes);
  const size_t cap = gcu_atomic_size_load(&fetcher->max_bytes);
  if (before > cap || bytes > cap - before) {
    (void)gcu_atomic_size_fetch_sub(&fetcher->bytes, bytes);
    return 1;
  }
  return 0;
}

static void port_release(void * ctx, size_t bytes) {
  LoopFetch * lf = ctx;
  (void)gcu_atomic_size_fetch_sub(&lf->owner->bytes, bytes);
}

static int port_pressed(void * ctx) {
  LoopFetch * lf = ctx;
  return gnio_budget_pressed(lf->owner->budget) ? 1 : 0;
}

static int64_t port_wall(void * ctx) {
  (void)ctx;
  return gnio_clock_unix_s(gnio_clock_system());
}

// ---- Ports: the dialer ----------------------------------------------------------

static void dial_unlink(Dial * d) {
  LoopFetch * lf = d->lf;
  if (d->prev != NULL) {
    d->prev->next = d->next;
  } else {
    lf->dials = d->next;
  }
  if (d->next != NULL) {
    d->next->prev = d->prev;
  }
  lf->ndials--;
}

// A dial that has nothing live is freed. The loop's fetcher may be freed with
// it, so this is called only as the last thing a callback does.
static void dial_settle(Dial * d) {
  if (d->dial != NULL || d->conn != NULL || d->in_open || d->guard != 0) {
    return;
  }
  LoopFetch * lf = d->lf;
  dial_unlink(d);
  gcu_allocator_free(lf->owner->budget_alloc, d);
}

static void on_open(GNIO_Conn * conn, void * ctx) {
  Dial * d = ctx;
  LoopFetch * lf = d->lf;
  d->conn = conn;
  if (d->closed) {
    return;
  }
  lf_enter(lf);
  d->in_open = 1;
  gcfetch_core_connected(lf->core, now_ms(), d->id);
  d->in_open = 0;
  lf_leave(lf);
}

static void on_data(GNIO_Conn * conn, void * ctx, const uint8_t * data,
    size_t len) {
  (void)conn;
  Dial * d = ctx;
  if (d->closed) {
    return;
  }
  LoopFetch * lf = d->lf;
  lf_enter(lf);
  d->guard++;
  gcfetch_core_data(lf->core, now_ms(), d->id, data, len);
  d->guard--;
  lf_leave(lf);
}

static void on_read_eof(GNIO_Conn * conn, void * ctx) {
  (void)conn;
  Dial * d = ctx;
  if (d->closed) {
    return;
  }
  LoopFetch * lf = d->lf;
  lf_enter(lf);
  d->guard++;
  gcfetch_core_eof(lf->core, now_ms(), d->id);
  d->guard--;
  lf_leave(lf);
}

static void on_end(GNIO_Conn * conn, void * ctx, GNIO_EndReason reason) {
  (void)reason;
  Dial * d = ctx;
  LoopFetch * lf = d->lf;
  d->conn = NULL;
  lf_enter(lf);
  if (!d->closed) {
    // An end the core did not ask for: a reset, a failed transport. A clean
    // end after the peer's close was reported is a connection the core has
    // finished with, and finds nothing.
    d->closed = 1;
    d->guard++;
    gcfetch_core_failed(lf->core, now_ms(), d->id);
    d->guard--;
  }
  dial_settle(d);
  lf_leave(lf);
  // The connection is the dialer's caller's: destroyed here, freed when the
  // call into it returns.
  gnio_conn_destroy(conn);
}

static void on_dialed(void * user, GNIO_Dial * dial, GNIO_Result result,
    GNIO_Conn * conn, const GNIO_DialReport * report) {
  (void)dial;
  (void)conn;
  (void)report;
  Dial * d = user;
  LoopFetch * lf = d->lf;
  d->dial = NULL;
  lf_enter(lf);
  if (result != GNIO_OK && !d->closed) {
    d->closed = 1;
    d->guard++;
    gcfetch_core_failed(lf->core, now_ms(), d->id);
    d->guard--;
  }
  dial_settle(d);
  lf_leave(lf);
}

static GCFETCH_Result dialer_ensure(GCFETCH_Fetcher * fetcher, GNIO_Dialer ** out) {
  (void)GCU_MUTEX_LOCK(fetcher->lock);
  GCFETCH_Result result = GCFETCH_OK;
  if (fetcher->dialer == NULL) {
    GNIO_Resolver judged;
    GNIO_Result r = gnio_resolver_judged(fetcher->budget_alloc,
        fetcher->have_resolver ? &fetcher->resolver : NULL, false,
        &fetcher->address_rule, &judged);
    if (r == GNIO_OK) {
      GNIO_DialerConfig dc;
      gnio_dialer_config_default(&dc);
      dc.resolver = &judged;
      dc.own_resolver = true;
      dc.budget = fetcher->budget;
      dc.clock = gnio_clock_system();
      r = gnio_dialer_create(&dc, &fetcher->dialer);
      if (r != GNIO_OK) {
        judged.destroy(judged.ctx);
      }
    }
    if (r != GNIO_OK) {
      result = r == GNIO_ERR_OOM ? GCFETCH_ERR_OOM : GCFETCH_ERR_INTERNAL;
    }
  }
  *out = fetcher->dialer;
  (void)GCU_MUTEX_UNLOCK(fetcher->lock);
  return result;
}

static GCFETCH_Result port_open(void * ctx, const char * host, size_t host_len,
    int ipv6, uint16_t port, GCFETCH_ConnId conn, void ** out_handle) {
  LoopFetch * lf = ctx;
  GNIO_Dialer * dialer = NULL;
  GCFETCH_Result result = dialer_ensure(lf->owner, &dialer);
  if (result != GCFETCH_OK) {
    return result;
  }
  char name[GCFETCH_HOST_MAX + 3];
  size_t n = 0;
  if (host_len > GCFETCH_HOST_MAX) {
    return GCFETCH_ERR_INVALID;
  }
  if (ipv6) {
    name[n++] = '[';
  }
  memcpy(name + n, host, host_len);
  n += host_len;
  if (ipv6) {
    name[n++] = ']';
  }
  Dial * d = gcu_allocator_calloc(lf->owner->budget_alloc, 1, sizeof *d);
  if (d == NULL) {
    return GCFETCH_ERR_OOM;
  }
  d->lf = lf;
  d->id = conn;
  GNIO_DialOptions o;
  memset(&o, 0, sizeof o);
  o.handler.on_open = on_open;
  o.handler.on_data = on_data;
  o.handler.on_read_eof = on_read_eof;
  o.handler.on_end = on_end;
  o.ctx = d;
  o.on_dialed = on_dialed;
  o.user = d;
  o.dial_ms = lf->url_ms;
  // Linked first: a dial that completes at once is told from the loop, and
  // never from inside this call, but the record is the loop's from here on.
  d->next = lf->dials;
  if (lf->dials != NULL) {
    lf->dials->prev = d;
  }
  lf->dials = d;
  lf->ndials++;
  GNIO_Result r = gnio_dial_name(dialer, lf->loop, name, n, port, &o, &d->dial);
  if (r != GNIO_OK) {
    d->dial = NULL;
    dial_unlink(d);
    gcu_allocator_free(lf->owner->budget_alloc, d);
    return r == GNIO_ERR_OOM ? GCFETCH_ERR_OOM
        : r == GNIO_ERR_LIMIT ? GCFETCH_ERR_LIMIT
                                : GCFETCH_ERR_IO;
  }
  *out_handle = d;
  return GCFETCH_OK;
}

static GCFETCH_Result port_write(
    void * ctx, void * handle, const uint8_t * data, size_t len) {
  (void)ctx;
  Dial * d = handle;
  if (d->conn == NULL || d->closed) {
    return GCFETCH_ERR_IO;
  }
  return gnio_conn_write(d->conn, data, len) == GNIO_OK ? GCFETCH_OK
                                                        : GCFETCH_ERR_IO;
}

static void port_close(void * ctx, void * handle) {
  (void)ctx;
  Dial * d = handle;
  if (d->closed) {
    return;
  }
  d->closed = 1;
  // Nothing is reported after this, so what is still live is ended: a dial
  // not yet told is canceled (its connection, if the connect completed, is
  // ended with it), and a connection is closed. The record is freed when its
  // last live part has ended, which may be inside these calls, after the
  // callback that made this one returns, or, for a dial canceled before any
  // connection, here: `net` reports nothing of a canceled dial, so there is
  // no callback to free the record, and it would stay (and with it the loop's
  // fetcher) for ever.
  d->guard++;
  if (d->dial != NULL) {
    GNIO_Dial * dial = d->dial;
    d->dial = NULL;
    (void)gnio_dial_cancel(dial);
  }
  if (d->conn != NULL) {
    (void)gnio_conn_close(d->conn, GNIO_END_LOCAL);
  }
  d->guard--;
  dial_settle(d);
}

// ---- The fetcher's face on a suspended handshake -----------------------------------

static size_t hash_conn(const GNIO_Conn * conn) {
  uintptr_t p = (uintptr_t)conn;
  p ^= p >> 17;
  p *= 0x9e3779b97f4a7c15ull >> (sizeof(uintptr_t) == 4 ? 32 : 0);
  return (size_t)(p >> 5) % SUSP_BUCKETS;
}

static void susp_add(LoopFetch * lf, Susp * s) {
  const size_t b = hash_conn(s->conn);
  s->next = lf->susp[b];
  lf->susp[b] = s;
  lf->nsusp++;
}

static int susp_remove(LoopFetch * lf, Susp * s) {
  Susp ** at = &lf->susp[hash_conn(s->conn)];
  while (*at != NULL) {
    if (*at == s) {
      *at = s->next;
      lf->nsusp--;
      return 1;
    }
    at = &(*at)->next;
  }
  return 0;
}

static Susp * susp_find(LoopFetch * lf, const GNIO_Conn * conn) {
  Susp * s = lf->susp[hash_conn(conn)];
  while (s != NULL && s->conn != conn) {
    s = s->next;
  }
  return s;
}

static void host_wanted(
    void * ctx, const GTLS_RevocationWant ** wants, size_t * count) {
  Susp * s = ctx;
  *wants = NULL;
  *count = 0;
  if (gtls_conn_revocation_wanted(s->handshake, wants, count) != GTLS_OK) {
    *wants = NULL;
    *count = 0;
  }
}

static GCFETCH_Result host_answer(void * ctx, size_t index, unsigned kind,
    const void * der, size_t len) {
  Susp * s = ctx;
  switch (gtls_conn_revocation_answer(s->handshake, index, kind, der, len)) {
  case GTLS_OK:
    return GCFETCH_OK;
  case GTLS_ERR_OOM:
    return GCFETCH_ERR_OOM;
  default:
    return GCFETCH_ERR_LIMIT;
  }
}

static void host_unavailable(void * ctx, size_t index) {
  Susp * s = ctx;
  (void)gtls_conn_revocation_unavailable(s->handshake, index);
}

static void host_resume(void * ctx, int64_t now) {
  (void)now; // net resumes at its own clock's second
  Susp * s = ctx;
  LoopFetch * lf = s->lf;
  GNIO_Conn * conn = s->conn;
  // Out of the table before the handshake goes on: the suspension is over,
  // and a connection that fails in the resume is never asked for its
  // cancel.
  (void)susp_remove(lf, s);
  gcu_allocator_free(lf->owner->budget_alloc, s);
  (void)gnio_conn_tls_resume(conn);
}

static int host_allow(void * ctx, const char * host, size_t len, unsigned port) {
  Susp * s = ctx;
  const GCFETCH_Fetcher * fetcher = s->lf->owner;
  return fetcher->allow(fetcher->allow_user, host, len, port) != 0;
}

// A handshake that cannot be fetched for: every want is unavailable, and it
// goes on.
static void give_up(
    GCFETCH_Fetcher * fetcher, GNIO_Conn * conn, GTLS_Conn * tls) {
  const GTLS_RevocationWant * wants = NULL;
  size_t count = 0;
  if (gtls_conn_revocation_wanted(tls, &wants, &count) == GTLS_OK) {
    for (size_t i = 0; i < count; i++) {
      if (wants[i].state == GTLS_FETCH_NONE) {
        tally(&fetcher->counts.asked, 1);
        tally(&fetcher->counts.unavailable, 1);
        (void)gtls_conn_revocation_unavailable(tls, i);
      }
    }
  }
  (void)gnio_conn_tls_resume(conn);
}

static LoopFetch * lf_find(GCFETCH_Fetcher * fetcher, GCU_Loop * loop) {
  (void)GCU_MUTEX_LOCK(fetcher->lock);
  LoopFetch * lf = fetcher->loops;
  while (lf != NULL && lf->loop != loop) {
    lf = lf->next;
  }
  (void)GCU_MUTEX_UNLOCK(fetcher->lock);
  return lf;
}

static LoopFetch * lf_make(GCFETCH_Fetcher * fetcher, GCU_Loop * loop) {
  LoopFetch * lf = gcu_allocator_calloc(fetcher->budget_alloc, 1, sizeof *lf);
  if (lf == NULL) {
    return NULL;
  }
  lf->owner = fetcher;
  lf->loop = loop;
  gcu_loop_op_init(&lf->timer, timer_fired, lf);
  GCFETCH_CoreConfig fc;
  memset(&fc, 0, sizeof fc);
  (void)GCU_MUTEX_LOCK(fetcher->lock);
  fc.settings = fetcher->settings;
  lf->generation = fetcher->generation;
  (void)GCU_MUTEX_UNLOCK(fetcher->lock);
  lf->url_ms = fc.settings.url_ms;
  fc.allocator = fetcher->budget_alloc;
  fc.address_rule = fetcher->address_rule;
  fc.user_agent = fetcher->user_agent;
  fc.ports.ctx = lf;
  fc.ports.open = port_open;
  fc.ports.write = port_write;
  fc.ports.close = port_close;
  fc.ports.charge = port_charge;
  fc.ports.release = port_release;
  fc.ports.pressed = port_pressed;
  fc.ports.wall = port_wall;
  if (gcfetch_core_create(&fc, &lf->core) != GCFETCH_OK) {
    gcu_allocator_free(fetcher->budget_alloc, lf);
    return NULL;
  }
  (void)GCU_MUTEX_LOCK(fetcher->lock);
  lf->next = fetcher->loops;
  if (fetcher->loops != NULL) {
    fetcher->loops->prev = lf;
  }
  fetcher->loops = lf;
  (void)GCU_MUTEX_UNLOCK(fetcher->lock);
  return lf;
}

// Gives a loop's core the settings gcfetch_configure() has taken since it last looked,
// on its own loop, before the suspension that is to be the first under them.
static void lf_refresh(LoopFetch * lf) {
  GCFETCH_Fetcher * fetcher = lf->owner;
  (void)GCU_MUTEX_LOCK(fetcher->lock);
  if (lf->generation != fetcher->generation &&
      gcfetch_core_configure(lf->core, &fetcher->settings) == GCFETCH_OK) {
    lf->generation = fetcher->generation;
    lf->url_ms = fetcher->settings.url_ms;
  }
  (void)GCU_MUTEX_UNLOCK(fetcher->lock);
}

static void fetcher_start(void * ctx, GNIO_Conn * conn, GTLS_Conn * tls) {
  GCFETCH_Fetcher * fetcher = ctx;
  // Read off the connection, never from the thread, which may run more than one
  // loop.
  GCU_Loop * loop = gnio_conn_loop(conn);
  if (loop == NULL) {
    give_up(fetcher, conn, tls);
    return;
  }
  LoopFetch * lf = lf_find(fetcher, loop);
  if (lf == NULL) {
    lf = lf_make(fetcher, loop);
  } else {
    lf_refresh(lf);
  }
  Susp * s = lf == NULL
      ? NULL
      : gcu_allocator_calloc(fetcher->budget_alloc, 1, sizeof *s);
  if (s == NULL) {
    if (lf != NULL && lf_idle(lf)) {
      lf_free(lf);
    }
    give_up(fetcher, conn, tls);
    return;
  }
  s->lf = lf;
  s->conn = conn;
  s->handshake = tls;
  susp_add(lf, s);
  GCFETCH_Host host;
  memset(&host, 0, sizeof host);
  host.ctx = s;
  host.wanted = host_wanted;
  host.answer = host_answer;
  host.unavailable = host_unavailable;
  host.resume = host_resume;
  host.allow = fetcher->allow != NULL ? host_allow : NULL;
  lf_enter(lf);
  // The core resumes the handshake from inside this call when there is
  // nothing to fetch, and frees `s` then.
  (void)gcfetch_core_begin(lf->core, now_ms(), &host, &s->slot);
  lf_leave(lf);
}

static void fetcher_cancel(void * ctx, GNIO_Conn * conn, GTLS_Conn * tls) {
  (void)tls;
  GCFETCH_Fetcher * fetcher = ctx;
  GCU_Loop * loop = gnio_conn_loop(conn);
  LoopFetch * lf = loop == NULL ? NULL : lf_find(fetcher, loop);
  if (lf == NULL) {
    return;
  }
  Susp * s = susp_find(lf, conn);
  if (s == NULL) {
    return;
  }
  (void)susp_remove(lf, s);
  lf_enter(lf);
  gcfetch_core_cancel(lf->core, now_ms(), &s->slot);
  gcu_allocator_free(fetcher->budget_alloc, s);
  lf_leave(lf);
}

// ---- The interface --------------------------------------------------------------

void gcfetch_config_default(GCFETCH_Config * config) {
  if (config == NULL) {
    return;
  }
  memset(config, 0, sizeof *config);
  gcfetch_settings_default(&config->settings);
}

// A field value of RFC 9110 section 5.5 that is not empty: visible characters,
// with spaces only between them. A tab and an octet above 0x7E, which the
// grammar allows, are refused.
static bool user_agent_ok(const char * text, size_t len) {
  if (len == 0 || len > GCFETCH_USER_AGENT_MAX || text[0] == ' ' ||
      text[len - 1] == ' ') {
    return false;
  }
  for (size_t i = 0; i < len; i++) {
    if (text[i] < 0x20 || text[i] > 0x7E) {
      return false;
    }
  }
  return true;
}

GCFETCH_Result gcfetch_create(
    const GCFETCH_Config * config, GCFETCH_Fetcher ** out) {
  if (out == NULL) {
    return GCFETCH_ERR_INVALID;
  }
  *out = NULL;
  if (config == NULL || config->budget == NULL ||
      gcfetch_settings_validate(&config->settings) != GCFETCH_OK) {
    return GCFETCH_ERR_INVALID;
  }
  const GNIO_Resolver * resolver = config->resolver;
  if (resolver != NULL &&
      (resolver->start == NULL || resolver->cancel == NULL ||
          (config->own_resolver && resolver->destroy == NULL))) {
    return GCFETCH_ERR_INVALID;
  }
  const char * agent = config->user_agent != NULL ? config->user_agent
                                                  : GCFETCH_DEFAULT_USER_AGENT;
  size_t agent_len = 0;
  while (agent_len <= GCFETCH_USER_AGENT_MAX && agent[agent_len] != '\0') {
    agent_len++;
  }
  if (!user_agent_ok(agent, agent_len)) {
    return GCFETCH_ERR_INVALID;
  }
  const GCFETCH_Allocator * base = config->allocator != NULL
      ? config->allocator
      : gcfetch_allocator_default();
  GCFETCH_Fetcher * fetcher = gcu_allocator_calloc(base, 1, sizeof *fetcher);
  if (fetcher == NULL) {
    return GCFETCH_ERR_OOM;
  }
  if (GCU_MUTEX_CREATE(fetcher->lock) != 0) {
    gcu_allocator_free(base, fetcher);
    return GCFETCH_ERR_OOM;
  }
  fetcher->base = base;
  fetcher->budget = config->budget;
  fetcher->budget_alloc = gnio_budget_allocator(config->budget);
  fetcher->settings = config->settings;
  fetcher->address_rule = config->address_rule;
  fetcher->allow = config->allow;
  fetcher->allow_user = config->allow_user;
  if (resolver != NULL) {
    fetcher->resolver = *resolver;
    fetcher->have_resolver = true;
    fetcher->own_resolver = config->own_resolver;
  }
  memcpy(fetcher->user_agent, agent, agent_len); // and calloc's zero after it
  fetcher->fetcher.ctx = fetcher;
  fetcher->fetcher.start = fetcher_start;
  fetcher->fetcher.cancel = fetcher_cancel;
  gcu_atomic_size_init(&fetcher->bytes, 0);
  gcu_atomic_size_init(
      &fetcher->max_bytes, config->settings.max_bytes_in_flight);
  *out = fetcher;
  return GCFETCH_OK;
}

GCFETCH_Result gcfetch_configure(
    GCFETCH_Fetcher * fetcher, const GCFETCH_Settings * settings) {
  if (fetcher == NULL || gcfetch_settings_validate(settings) != GCFETCH_OK) {
    return GCFETCH_ERR_INVALID;
  }
  (void)GCU_MUTEX_LOCK(fetcher->lock);
  fetcher->settings = *settings;
  fetcher->generation++;
  gcu_atomic_size_store(&fetcher->max_bytes, settings->max_bytes_in_flight);
  (void)GCU_MUTEX_UNLOCK(fetcher->lock);
  return GCFETCH_OK;
}

const GNIO_TlsFetcher * gcfetch_tls_fetcher(const GCFETCH_Fetcher * fetcher) {
  return fetcher == NULL ? NULL : &fetcher->fetcher;
}

size_t gcfetch_quiesce(GCFETCH_Fetcher * fetcher) {
  if (fetcher == NULL) {
    return 0;
  }
  size_t left = 0;
  (void)GCU_MUTEX_LOCK(fetcher->lock);
  for (const LoopFetch * lf = fetcher->loops; lf != NULL; lf = lf->next) {
    left++;
  }
  if (left == 0 && fetcher->dialer != NULL) {
    size_t out = 0;
    if (gnio_dialer_destroy(fetcher->dialer, &out) == GNIO_OK) {
      fetcher->dialer = NULL;
    } else {
      left = out > 0 ? out : 1;
    }
  }
  (void)GCU_MUTEX_UNLOCK(fetcher->lock);
  return left;
}

GCFETCH_Result gcfetch_destroy(
    GCFETCH_Fetcher * fetcher, size_t * out_outstanding) {
  const size_t left = gcfetch_quiesce(fetcher);
  if (out_outstanding != NULL) {
    *out_outstanding = left;
  }
  if (left != 0) {
    return GCFETCH_ERR_REFUSED;
  }
  if (fetcher == NULL) {
    return GCFETCH_OK;
  }
  if (fetcher->own_resolver) {
    fetcher->resolver.destroy(fetcher->resolver.ctx);
  }
  (void)GCU_MUTEX_DESTROY(fetcher->lock);
  const GCFETCH_Allocator * base = fetcher->base;
  gcu_allocator_free(base, fetcher);
  return GCFETCH_OK;
}

static uint64_t counted(const uint64_t * slot) {
  return gcu_atomic_load_relaxed_u64(slot);
}

void gcfetch_counts(const GCFETCH_Fetcher * fetcher, GCFETCH_Counts * out) {
  if (out == NULL) {
    return;
  }
  memset(out, 0, sizeof *out);
  if (fetcher == NULL) {
    return;
  }
  const GCFETCH_Counts * from = &fetcher->counts;
  out->asked = counted(&from->asked);
  out->answered = counted(&from->answered);
  out->unavailable = counted(&from->unavailable);
  out->abandoned = counted(&from->abandoned);
  out->shared = counted(&from->shared);
  out->dials = counted(&from->dials);
  out->fetch_timeouts = counted(&from->fetch_timeouts);
  out->url_timeouts = counted(&from->url_timeouts);
}

// ---- For the library's own tests --------------------------------------------------

GCFETCH_FetcherState gcfetch_state(GCFETCH_Fetcher * fetcher) {
  GCFETCH_FetcherState st;
  memset(&st, 0, sizeof st);
  (void)GCU_MUTEX_LOCK(fetcher->lock);
  st.a_loop = fetcher->loops;
  for (const LoopFetch * lf = fetcher->loops; lf != NULL; lf = lf->next) {
    st.loops++;
    st.suspended += lf->nsusp;
  }
  if (fetcher->dialer != NULL) {
    st.dials = gnio_dialer_outstanding(fetcher->dialer);
  }
  (void)GCU_MUTEX_UNLOCK(fetcher->lock);
  st.bytes = gcu_atomic_size_load(&fetcher->bytes);
  return st;
}
