"""Exact lattice reduction and root search for this classroom game only.

reduce_basis is LLL with delta = 3/4, the same method as on the page. It works with whole numbers
only, so the page and this file give the same rows for the same basis.
"""


def determinant(rows):
    """The exact determinant of a square matrix of whole numbers (Bareiss's method)."""
    matrix = [list(row) for row in rows]
    sign, previous = 1, 1
    for step in range(len(matrix) - 1):
        pivot = next((r for r in range(step, len(matrix)) if matrix[r][step]), None)
        if pivot is None:
            return 0
        if pivot != step:
            matrix[step], matrix[pivot] = matrix[pivot], matrix[step]
            sign = -sign
        top = matrix[step]
        for row in matrix[step + 1:]:
            for column in range(step + 1, len(matrix)):
                row[column] = (row[column] * top[step] - row[step] * top[column]) // previous
        previous = top[step]
    return sign * matrix[-1][-1]


def _dot(left, right):
    return sum(a * b for a, b in zip(left, right))


def reduce_basis(rows):
    """Return a reduced basis of the same lattice. The rows must be linearly independent."""
    basis = [list(row) for row in rows]
    size = len(basis)
    # Whole-number Gram-Schmidt: gram[i] is the determinant of the first i inner products, and
    # part[i][j] / gram[j + 1] is the usual factor mu of row i along row j.
    gram = [1] * (size + 1)
    part = [[0] * size for _ in range(size)]
    for i in range(size):
        for j in range(i + 1):
            value = _dot(basis[i], basis[j])
            for k in range(j):
                value = (gram[k + 1] * value - part[i][k] * part[j][k]) // gram[k]
            if j < i:
                part[i][j] = value
            else:
                gram[i + 1] = value

    k = 1
    while k < size:
        for j in range(k - 1, -1, -1):  # make row k short along the earlier rows
            times = (2 * abs(part[k][j]) + gram[j + 1]) // (2 * gram[j + 1])
            if part[k][j] < 0:
                times = -times
            if times:
                basis[k] = [a - times * b for a, b in zip(basis[k], basis[j])]
                for i in range(j):
                    part[k][i] -= times * part[j][i]
                part[k][j] -= times * gram[j + 1]
        before, here, after, along = gram[k - 1], gram[k], gram[k + 1], part[k][k - 1]
        if 4 * after * before >= 3 * here * here - 4 * along * along:  # the Lovasz condition
            k += 1
            continue
        basis[k], basis[k - 1] = basis[k - 1], basis[k]
        gram[k] = (before * after + along * along) // here
        for j in range(k - 1):
            part[k][j], part[k - 1][j] = part[k - 1][j], part[k][j]
        for i in range(k + 1, size):
            a, b = part[i][k - 1], part[i][k]
            part[i][k] = (after * a - along * b) // here
            part[i][k - 1] = (before * b + along * a) // here
        k = max(1, k - 1)
    return basis


def _value(h, x):
    total = 0
    for number in reversed(h):
        total = total * x + number
    return total


def _places(h, limit):
    """Whole numbers n from 0 to limit - 1, one for every root of h between n and n + 1, and some more."""
    if len(h) < 2:
        return []
    # Between two places of the derivative, h only rises or only falls. So bisection finds its root.
    turns = _places([i * number for i, number in enumerate(h)][1:], limit)
    found = set(turns)
    for low, high in zip([0] + [n + 1 for n in turns], turns + [limit - 1]):
        if low > high:
            continue
        if _value(h, high) == 0:
            found.add(high)
        positive = _value(h, low) > 0
        if _value(h, low) == 0:
            found.add(low)
        elif (_value(h, high) > 0) != positive:
            while high - low > 1:
                middle = (low + high) // 2
                value = _value(h, middle)
                if value == 0:
                    found.add(middle)
                    break
                if (value > 0) == positive:
                    low = middle
                else:
                    high = middle
            found.add(low)
    return sorted(found)


def whole_roots(h, limit):
    """Every whole number x with 0 <= x < limit and h(x) = 0. h holds the numbers in front of 1, x, x^2, ..."""
    h = list(h)
    while h[-1] == 0:
        h.pop()
    return [x for x in _places(h, limit) if _value(h, x) == 0]
