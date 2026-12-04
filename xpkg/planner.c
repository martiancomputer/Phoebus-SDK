/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "planner.h"
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
/* Numeric runs compare without integer conversion, including arbitrarily long
 * versions. */
static int compare_segments(const char *a, const char *b) {
  while (*a || *b) {
    if (*a == '~' || *b == '~') {
      if (*a != '~')
        return 1;
      if (*b != '~')
        return -1;
      a++;
      b++;
      continue;
    }
    if (isdigit((unsigned char)*a) && isdigit((unsigned char)*b)) {
      const char *x, *y;
      size_t nx, ny;
      while (*a == '0')
        a++;
      while (*b == '0')
        b++;
      x = a;
      y = b;
      while (isdigit((unsigned char)*a))
        a++;
      while (isdigit((unsigned char)*b))
        b++;
      nx = (size_t)(a - x);
      ny = (size_t)(b - y);
      if (nx != ny)
        return nx > ny ? 1 : -1;
      if (nx && memcmp(x, y, nx))
        return memcmp(x, y, nx) > 0 ? 1 : -1;
    } else {
      if (*a != *b)
        return (unsigned char)*a > (unsigned char)*b ? 1 : -1;
      if (*a)
        a++;
      if (*b)
        b++;
    }
  }
  return 0;
}
int rpk_version_compare(const char *a, const char *b) {
  char ae[128] = "0", be[128] = "0";
  const char *ac = strchr(a, ':'), *bc = strchr(b, ':');
  if (ac && (size_t)(ac - a) < sizeof ae) {
    size_t i;
    for (i = 0; i < (size_t)(ac - a) && isdigit((unsigned char)a[i]); i++)
      ;
    if (i && (a + i == ac)) {
      memcpy(ae, a, i);
      ae[i] = 0;
      a = ac + 1;
    }
  }
  if (bc && (size_t)(bc - b) < sizeof be) {
    size_t i;
    for (i = 0; i < (size_t)(bc - b) && isdigit((unsigned char)b[i]); i++)
      ;
    if (i && (b + i == bc)) {
      memcpy(be, b, i);
      be[i] = 0;
      b = bc + 1;
    }
  }
  int epoch = compare_segments(ae, be);
  return epoch ? epoch : compare_segments(a, b);
}
static int relation(const char *name, const char *version, const char *req) {
  size_t n = strcspn(req, "<>=");
  const char *op = req + n;
  int c;
  if (strlen(name) != n || strncmp(name, req, n))
    return 0;
  if (!*op)
    return 1;
  if (!*version)
    return 0;
  if (op[0] == '=' && op[1] != '=')
    c = rpk_version_compare(version, op + 1);
  else if ((op[0] == '<' || op[0] == '>') && op[1] == '=')
    c = rpk_version_compare(version, op + 2);
  else if (op[0] == '<' || op[0] == '>')
    c = rpk_version_compare(version, op + 1);
  else
    return 0;
  return op[0] == '='   ? c == 0
         : op[0] == '<' ? (op[1] == '=' ? c <= 0 : c < 0)
                        : (op[1] == '=' ? c >= 0 : c > 0);
}
int rpk_package_satisfies(const struct rpk_package *p, const char *req) {
  unsigned i;
  if (relation(p->name, p->version, req))
    return 1;
  for (i = 0; i < p->provides_count; i++) {
    char name[RPK_FIELD_MAX];
    const char *eq = strchr(p->provides[i], '=');
    size_t n = eq ? (size_t)(eq - p->provides[i]) : strlen(p->provides[i]);
    memcpy(name, p->provides[i], n);
    name[n] = 0;
    if (relation(name, eq ? eq + 1 : "", req))
      return 1;
  }
  return 0;
}
struct solver {
  const struct rpk_package *candidates[2 * RPK_PLAN_MAX];
  size_t nc;
  const char *roots[2 * RPK_PLAN_MAX];
  size_t nr;
  unsigned long steps;
};
static int satisfies(struct rpk_plan *p, const char *req) {
  size_t i;
  for (i = 0; i < p->count; i++)
    if (rpk_package_satisfies(p->packages[i], req))
      return 1;
  return 0;
}
static int conflict(const struct rpk_package *a, const struct rpk_package *b) {
  unsigned j;
  if (!strcmp(a->name, b->name))
    return 1;
  for (j = 0; j < a->conflicts_count; j++)
    if (rpk_package_satisfies(b, a->conflicts[j]))
      return 1;
  for (j = 0; j < b->conflicts_count; j++)
    if (rpk_package_satisfies(a, b->conflicts[j]))
      return 1;
  return 0;
}
static int solve(struct solver *s, struct rpk_plan *p) {
  const char *req = NULL;
  size_t i, j;
  unsigned k;
  if (++s->steps > 100000)
    return -1;
  for (i = 0; i < s->nr; i++)
    if (!satisfies(p, s->roots[i])) {
      req = s->roots[i];
      break;
    }
  if (!req)
    for (i = 0; i < p->count && !req; i++)
      for (k = 0; k < p->packages[i]->depends_count; k++)
        if (!satisfies(p, p->packages[i]->depends[k])) {
          req = p->packages[i]->depends[k];
          break;
        }
  if (!req)
    return 1;
  if (p->count == RPK_PLAN_MAX)
    return 0;
  for (i = 0; i < s->nc; i++)
    if (rpk_package_satisfies(s->candidates[i], req)) {
      for (j = 0; j < p->count; j++)
        if (conflict(s->candidates[i], p->packages[j]))
          break;
      if (j < p->count)
        continue;
      p->packages[p->count++] = s->candidates[i];
      int r = solve(s, p);
      if (r == 1)
        return 1;
      p->count--;
      if (r < 0)
        return r;
    }
  return 0;
}
static int valid(const struct rpk_package *p) {
  unsigned i;
  if (!memchr(p->name, 0, sizeof p->name) || !p->name[0] ||
      !memchr(p->version, 0, sizeof p->version) || !p->version[0] ||
      p->depends_count > RPK_REL_MAX || p->provides_count > RPK_REL_MAX ||
      p->conflicts_count > RPK_REL_MAX || p->groups_count > RPK_REL_MAX)
    return 0;
  for (i = 0; i < RPK_REL_MAX; i++)
    if (!memchr(p->depends[i], 0, RPK_FIELD_MAX) ||
        !memchr(p->provides[i], 0, RPK_FIELD_MAX) ||
        !memchr(p->conflicts[i], 0, RPK_FIELD_MAX) ||
        !memchr(p->groups[i], 0, RPK_FIELD_MAX))
      return 0;
  return 1;
}
int rpk_plan_build(const struct rpk_package *repo, size_t nr,
                   const struct rpk_plan_installed *in, size_t ni,
                   const char *const *requests, size_t nq,
                   enum rpk_plan_mode mode, struct rpk_plan *out, char *error,
                   size_t es) {
  struct solver s = {0};
  size_t i, j, k;
  int result;
  unsigned char remove[RPK_PLAN_MAX] = {0};
  memset(out, 0, sizeof *out);
  if (nr > RPK_PLAN_MAX || ni > RPK_PLAN_MAX || nq > RPK_PLAN_MAX)
    goto invalid;
  for (i = 0; i < nq; i++)
    if (!requests[i] || !requests[i][0] || strlen(requests[i]) >= RPK_FIELD_MAX)
      goto invalid;
  for (i = 0; i < nr; i++)
    if (!valid(repo + i))
      goto invalid;
  for (i = 0; i < ni; i++)
    if (!in[i].package || !valid(in[i].package))
      goto invalid;
  if (mode == RPK_PLAN_REMOVE_RECURSIVE) {
    for (i = 0; i < nq; i++) {
      for (j = 0; j < ni; j++)
        if (!strcmp(in[j].package->name, requests[i])) {
          remove[j] = 1;
          break;
        }
      if (j == ni)
        goto invalid;
    }
    /* Mark all packages reachable from retained explicitly installed roots. */
    unsigned char keep[RPK_PLAN_MAX] = {0};
    int changed = 1;
    for (i = 0; i < ni; i++)
      keep[i] = (unsigned char)(in[i].explicit_install && !remove[i]);
    while (changed) {
      changed = 0;
      for (i = 0; i < ni; i++)
        if (keep[i])
          for (k = 0; k < in[i].package->depends_count; k++) {
            for (j = 0; j < ni; j++)
              if (!remove[j] && rpk_package_satisfies(
                                    in[j].package, in[i].package->depends[k]))
                break;
            if (j == ni)
              goto unsatisfied;
            if (!keep[j]) {
              keep[j] = 1;
              changed = 1;
            }
          }
    }
    for (i = 0; i < ni; i++)
      if (keep[i]) {
        out->packages[out->count] = in[i].package;
        out->explicit_install[out->count++] =
            (unsigned char)!!in[i].explicit_install;
      }
    return 0;
  }
  if (mode != RPK_PLAN_INSTALL && mode != RPK_PLAN_UPGRADE)
    goto invalid;
  for (i = 0; i < nr; i++)
    s.candidates[s.nc++] = repo + i;
  /* Highest versions first; backtrack to a complete compatible snapshot set. */
  for (i = 0; i < s.nc; i++)
    for (j = i + 1; j < s.nc; j++)
      if (rpk_version_compare(s.candidates[i]->version,
                              s.candidates[j]->version) < 0) {
        const struct rpk_package *p = s.candidates[i];
        s.candidates[i] = s.candidates[j];
        s.candidates[j] = p;
      }
  /* A synchronized transaction resolves entirely against its signed snapshot.
   * Installed versions absent from the snapshot cannot silently survive. */
  if (!nr && mode == RPK_PLAN_INSTALL && !nq)
    for (i = 0; i < ni; i++)
      s.candidates[s.nc++] = in[i].package;
  for (i = 0; i < ni; i++)
    s.roots[s.nr++] = in[i].package->name;
  for (i = 0; i < nq; i++) {
    int group = 0;
    for (j = 0; j < nr; j++)
      for (k = 0; k < repo[j].groups_count; k++)
        if (!strcmp(requests[i], repo[j].groups[k])) {
          if (s.nr == 2 * RPK_PLAN_MAX)
            goto invalid;
          s.roots[s.nr++] = repo[j].name;
          group = 1;
          break;
        }
    if (!group) {
      if (s.nr == 2 * RPK_PLAN_MAX)
        goto invalid;
      s.roots[s.nr++] = requests[i];
    }
  }
  result = solve(&s, out);
  if (result != 1)
    goto unsatisfied;
  for (i = 0; i < out->count; i++) {
    for (j = 0; j < ni; j++)
      if (!strcmp(out->packages[i]->name, in[j].package->name) &&
          in[j].explicit_install)
        out->explicit_install[i] = 1;
    for (j = 0; j < nq; j++) {
      if (rpk_package_satisfies(out->packages[i], requests[j]))
        out->explicit_install[i] = 1;
      for (k = 0; k < out->packages[i]->groups_count; k++)
        if (!strcmp(out->packages[i]->groups[k], requests[j]))
          out->explicit_install[i] = 1;
    }
  }
  return 0;
invalid:
  if (es)
    snprintf(error, es, "invalid or excessive planner input");
  return -1;
unsatisfied:
  memset(out, 0, sizeof *out);
  if (es)
    snprintf(error, es,
             "no coherent dependency solution (or solver bound exceeded)");
  return -1;
}
