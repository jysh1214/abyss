long nested(int arg0, int arg1)
{
    long var_20 = 0;
    for (int var_24 = 0; var_24 < arg0; var_24++) {
        for (int var_28 = 0; var_28 < arg1; var_28++)
            var_20 += (long)var_24 * var_28;
    }
    return var_20;
}
