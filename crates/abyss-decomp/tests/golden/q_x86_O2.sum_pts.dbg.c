int sum_pts(const struct pt *p, int n)
{
    if (n <= 0)
        return 0;
    int s = 0;
    long i = 0;
    do {
        s += p[i].y * p[i].x;
        i++;
    } while ((unsigned int)n != i);
    return s;
}
