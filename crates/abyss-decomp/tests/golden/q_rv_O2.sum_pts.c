int sum_pts(long arg0, long arg1)
{
    if (arg1 <= 0)
        return 0;
    long v1 = arg0 + 4;
    long v2 = (arg1 << 3) + v1;
    int v3 = 0;
    do {
        int v4 = *(int *)(v1 - 4);
        int v5 = *(int *)v1;
        v1 += 8;
        v3 += v5 * v4;
    } while (v1 != v2);
    return v3;
}
