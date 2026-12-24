struct Point {
    int x;
    int y;
};

static int gTotal = 0;

int add(int a, int b) {
    int c = a + b;
    c = c - 1;
    return c;
}

int sum_fields(struct Point *p) {
    int s = p->x + p->y;
    return s;
}

int loop(int n) {
    int total = 0;
    for (int i = 0; i < n; i++) {
        total += i;
    }
    return total;
}

int branch(int x) {
    if (x > 0) {
        return 1;
    } else {
        return 0;
    }
}

int call_site(void) {
    return add(1, 2);
}
