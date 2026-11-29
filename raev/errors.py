class APIError(RuntimeError):
    def __init__(self, category: str, message: str, status: int | None = None):
        super().__init__(message)
        self.category = category
        self.status = status

class ToolParseError(ValueError):
    pass

class OperatorStop(RuntimeError):
    pass
