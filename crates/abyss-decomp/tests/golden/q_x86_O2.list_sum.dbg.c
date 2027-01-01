long list_sum(const struct node *n)
{
    if (n == NULL)
        return 0;
    long s = 0;
    do {
        if (n->tag != 0)
            s += n->val;
        n = n->next;
    } while (n != NULL);
    return s;
}
