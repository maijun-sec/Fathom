/* R616 gate: the sidecar harvests a record layout on demand.
 *
 * The file includes two system headers, declares a record of its own,
 * and mentions that record both directly and through a field of
 * another record.  The record table the sidecar produces must hold the
 * layouts of *these* records — not the layouts of every record of every
 * included header.
 */
#include <stdio.h>
#include <time.h>

struct point {
    int x;
    int y;
};

struct line {
    struct point a;
    struct point b;
};

static struct line make_line(void)
{
    struct line l;

    l.a.x = 1;
    l.a.y = 2;
    l.b = l.a;
    return l;
}

int use_point(const struct point *p)
{
    return p->x + p->y;
}
