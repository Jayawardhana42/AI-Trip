import random
import time
import turtle

# Game එකේ වේගය සහ ලකුණු
speed = 0.12
score = 0
high_score = 0

# Window එක හදාගමු
screen = turtle.Screen()
screen.title("Snake Game - Python")
screen.bgcolor("#1e1e2e")  # ලස්සන dark background එකක්
screen.setup(width=600, height=600)
screen.tracer(0)  # Screen එක අපි කියන වෙලාවට විතරක් update වෙන්න

# නයාගේ ඔළුව (Snake head)
head = turtle.Turtle()
head.speed(0)
head.shape("square")
head.color("#a6e3a1")  # කොළ පාට
head.penup()
head.goto(0, 0)
head.direction = "stop"

# කෑම (Food)
food = turtle.Turtle()
food.speed(0)
food.shape("circle")
food.color("#f38ba8")  # රතු/රෝස පාට
food.penup()
food.goto(0, 100)

# නයාගේ ඇඟේ කොටස් දාන්න list එකක්
body_parts = []

# Score එක පෙන්නන pen එක
pen = turtle.Turtle()
pen.speed(0)
pen.shape("square")
pen.color("white")
pen.penup()
pen.hideturtle()
pen.goto(0, 260)
pen.write(
    "Score: 0   High Score: 0", align="center", font=("Arial", 18, "bold")
)


# දිශාවන් මාරු කරන functions (ආපහු හැරෙන්න බැරි වෙන්න check කරනවා)
def go_up():
  if head.direction != "down":
    head.direction = "up"


def go_down():
  if head.direction != "up":
    head.direction = "down"


def go_left():
  if head.direction != "right":
    head.direction = "left"


def go_right():
  if head.direction != "left":
    head.direction = "right"


# නයා ඉස්සරහට යන function එක
def move():
  if head.direction == "up":
    y = head.ycor()
    head.sety(y + 20)
  elif head.direction == "down":
    y = head.ycor()
    head.sety(y - 20)
  elif head.direction == "left":
    x = head.xcor()
    head.setx(x - 20)
  elif head.direction == "right":
    x = head.xcor()
    head.setx(x + 20)


# Game එක මුල ඉඳන් පටන් ගන්න (Game Over වුණාම)
def reset_game():
  global score, speed
  time.sleep(0.8)
  head.goto(0, 0)
  head.direction = "stop"

  # පරණ ඇඟේ කොටස් screen එකෙන් අයින් කරමු
  for part in body_parts:
    part.goto(1000, 1000)
  body_parts.clear()

  # ලකුණු සහ වේගය මුලට ගමු
  score = 0
  speed = 0.12
  update_score()


def update_score():
  pen.clear()
  pen.write(
      f"Score: {score}   High Score: {high_score}",
      align="center",
      font=("Arial", 18, "bold"),
  )


# Keyboard keys connect කරමු (Arrow keys සහ W,A,S,D දෙකම වැඩ)
screen.listen()
screen.onkeypress(go_up, "Up")
screen.onkeypress(go_down, "Down")
screen.onkeypress(go_left, "Left")
screen.onkeypress(go_right, "Right")

screen.onkeypress(go_up, "w")
screen.onkeypress(go_down, "s")
screen.onkeypress(go_left, "a")
screen.onkeypress(go_right, "d")

# ප්‍රධාන Game Loop එක
while True:
  screen.update()

  # බිත්තියේ වැදුණද කියලා බලමු
  if (
      head.xcor() > 280
      or head.xcor() < -280
      or head.ycor() > 280
      or head.ycor() < -280
  ):
    reset_game()

  # කෑම එක කෑවද කියලා බලමු
  if head.distance(food) < 20:
    # කෑම එක වෙන තැනකට දාමු
    x = random.randint(-13, 13) * 20
    y = random.randint(-13, 13) * 20
    food.goto(x, y)

    # නයාගේ ඇඟට අලුත් කොටසක් එකතු කරමු
    new_part = turtle.Turtle()
    new_part.speed(0)
    new_part.shape("square")
    new_part.color("#94e2d5")  # ටිකක් වෙනස් කොළ/නිල් පාටක්
    new_part.penup()
    body_parts.append(new_part)

    # වේගය ටිකක් වැඩි කරමු, ලකුණුත් වැඩි කරමු
    if speed > 0.05:
      speed -= 0.002

    score += 10
    if score > high_score:
      high_score = score
    update_score()

  # ඇඟේ අනිත් කොටස් ඔළුව පස්සෙන් ගෙනියමු
  for i in range(len(body_parts) - 1, 0, -1):
    x = body_parts[i - 1].xcor()
    y = body_parts[i - 1].ycor()
    body_parts[i].goto(x, y)

  # පළවෙනි ඇඟේ කොටස ඔළුව තිබුණ තැනට ගේමු
  if len(body_parts) > 0:
    x = head.xcor()
    y = head.ycor()
    body_parts[0].goto(x, y)

  move()

  # නයාගේ ඔළුව ඇඟේම වැදුණද කියලා බලමු
  for part in body_parts:
    if part.distance(head) < 20:
      reset_game()

  time.sleep(speed)
