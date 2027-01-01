int classify(unsigned int arg0)
{
    int v1;
    if ((int)arg0 < 0)
        return -1;
    if (arg0 == 0)
        return 0;
    if (arg0 < 10) {
        v1 = 1;
    } else {
        v1 = 3 - (arg0 < 100);
    }
    return v1;
}
